import http.client
import json
import sys
import time

origin = "https://dyov.io"
path = "/v1/member-node"

def request(method, headers):
    conn = http.client.HTTPConnection("127.0.0.1", 17861, timeout=10)
    try:
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()

for attempt in range(20):
    try:
        status, headers, data = request("GET", {"Origin": origin})
        break
    except ConnectionRefusedError:
        if attempt == 19:
            raise
        time.sleep(0.5)
assert status == 200 and headers.get("Access-Control-Allow-Origin") == origin
assert json.loads(data) == {"app":"VIN-CENT Member Node","version":1,
                            "runtime":sys.argv[1],"linked_account":sys.argv[2] if len(sys.argv) > 2 else None}
status, headers, _ = request("OPTIONS", {"Origin":origin, "Access-Control-Request-Method":"GET",
                                        "Access-Control-Request-Private-Network":"true"})
assert status == 204 and headers.get("Access-Control-Allow-Origin") == origin
assert headers.get("Access-Control-Allow-Private-Network") == "true"
for extra in ({"Origin":"https://example.org"}, {}, {"Origin":origin, "Host":"example.org"}):
    status, headers, data = request("GET", extra)
    assert status == 403 and "Access-Control-Allow-Origin" not in headers and not data
print("PASS - meCo can read local node status:", sys.argv[1])
