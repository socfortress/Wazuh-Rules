"""Runs INSIDE the throwaway wazuh-manager test container (copied there by run_tests.sh). Never on a live manager.

Sends test events to wazuh-analysisd's queue socket the way the agent pipeline delivers them, then reads each
verdict back from archives.json (the test container sets logall_json=yes):

  winevt  queue "f", the agent's eventchannel wire format {"Message": ..., "Event": "<Event>...</Event>"}, so the
          event takes the production windows_eventchannel decode path. (wazuh-logtest would hand it to the
          generic json decoder instead.)
  text    queue "1" with the step's location, like a line read by logcollector.

argv[1]: JSON {"steps": [{"key", "kind": "winevt"|"text", "location", "system"+"eventdata" | "event"}, ...]}
stdout:  JSON list, one result per step, in step order.
"""
import json
import os
import socket
import sys
import time
from xml.sax.saxutils import escape

QUEUE_SOCKET = "/var/ossec/queue/sockets/queue"
ARCHIVES = "/var/ossec/logs/archives/archives.json"


def attr(value):
    # Windows renders attributes in single quotes. analysisd re-serialises the Event string with cJSON before it
    # parses the XML, which would backslash-escape double quotes.
    return "'" + escape(str(value), {"'": "&apos;", '"': "&quot;"}) + "'"


def winevt_message(system, eventdata, record_id):
    """Build the agent's eventchannel message. eventdata holds plain (unescaped) values keyed like data.win.eventdata."""
    s = system
    xml = ["<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>",
           "<Provider Name=%s Guid=%s/>" % (attr(s["providerName"]), attr(s["providerGuid"]))]
    for tag in ("EventID", "Version", "Level", "Task", "Opcode", "Keywords"):
        xml.append("<%s>%s</%s>" % (tag, escape(str(s[tag[0].lower() + tag[1:]])), tag))
    xml.append("<TimeCreated SystemTime=%s/>" % attr(s["systemTime"]))
    xml.append("<EventRecordID>%s</EventRecordID><Correlation/>" % record_id)
    xml.append("<Execution ProcessID=%s ThreadID=%s/>" % (attr(s["processID"]), attr(s["threadID"])))
    xml.append("<Channel>%s</Channel><Computer>%s</Computer><Security/></System><EventData>"
               % (escape(s["channel"]), escape(s["computer"])))
    for key, value in eventdata.items():
        # The decoder lower-cases the first letter of each Data Name, so build the name back from the key.
        xml.append("<Data Name=%s>%s</Data>" % (attr(key[0].upper() + key[1:]), escape(str(value))))
    xml.append("</EventData></Event>")
    return json.dumps({"Message": s.get("message", ""), "Event": "".join(xml)})


def archived_location(location):
    """An integration sends an agent's event from "[001] (name) ip->location"; archives.json keeps only "location"."""
    if location.startswith("[") and "->" in location:
        return location.split("->", 1)[1]
    return location


def send(sock, queue, location, message):
    loc = location.replace("|", "||").replace(":", "|:")
    sock.send(("%s:%s:%s" % (queue, loc, message)).encode("utf-8"))


class Archive(object):
    def __init__(self, path):
        self.path = path
        self.offset = os.path.getsize(path) if os.path.exists(path) else 0
        self.partial = ""

    def new_entries(self):
        if not os.path.exists(self.path):
            return []
        if os.path.getsize(self.path) < self.offset:  # rotated
            self.offset = 0
        with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(self.offset)
            data = self.partial + fh.read()
            self.offset = fh.tell()
        lines = data.split("\n")
        self.partial = lines.pop()
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
        return out


def main():
    steps = json.load(open(sys.argv[1]))["steps"]
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.connect(QUEUE_SOCKET)
    archive = Archive(ARCHIVES)

    nonce = "agentic-readiness-%d" % int(time.time() * 1000)
    ready = False
    for _ in range(30):
        send(sock, "1", "agentic-readiness", nonce)
        end = time.time() + 2
        while time.time() < end and not ready:
            ready = any(e.get("full_log") == nonce for e in archive.new_entries())
            time.sleep(0.1)
        if ready:
            break
    if not ready:
        print(json.dumps({"fatal": "analysisd did not process the readiness probe"}))
        return 2

    record_id = 900000000 + int(time.time()) % 100000 * 1000
    by_record, by_line = {}, {}
    for step in steps:
        if step["kind"] == "winevt":
            record_id += 1
            by_record[str(record_id)] = step["key"]
            send(sock, "f", step.get("location", "EventChannel"),
                 winevt_message(step["system"], step["eventdata"], record_id))
        else:
            by_line[(step["event"].rstrip("\r\n"), archived_location(step["location"]))] = step["key"]
            send(sock, "1", step["location"], step["event"])
        time.sleep(0.002)  # keep the datagram queue from overflowing

    results = {}
    last_progress = time.time()
    while len(results) < len(steps) and time.time() - last_progress < 30:
        entries = archive.new_entries()
        if not entries:
            time.sleep(0.2)
            continue
        last_progress = time.time()
        for e in entries:
            record = e.get("data", {}).get("win", {}).get("system", {}).get("eventRecordID")
            if record and e.get("decoder", {}).get("name") == "windows_eventchannel":
                key = by_record.get(record)
            else:
                key = by_line.get(((e.get("full_log") or "").rstrip("\r\n"), e.get("location")))
            if key and key not in results:
                rule = e.get("rule") or {}
                results[key] = {"key": key, "decoder": e.get("decoder", {}).get("name"), "rule_id": rule.get("id"),
                                "level": rule.get("level"), "description": rule.get("description"),
                                "groups": rule.get("groups", [])}
    print(json.dumps([results.get(s["key"], {"key": s["key"], "error": "not seen in archives.json"}) for s in steps]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
