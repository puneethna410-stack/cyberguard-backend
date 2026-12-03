import os, tempfile; os.environ["CG_DB"] = tempfile.mktemp(suffix=".db")
import server; c = server.app.test_client(); J = lambda **k: dict(json=k)
r = c.post("/api/register", **J(name="Meena", identifier="Meena@Mail.com", password="secret1", device="Laptop Chrome")); assert r.status_code == 201, r.json; T1 = r.json["token"]
assert c.post("/api/register", **J(name="X", identifier="meena@mail.com", password="secret1")).status_code == 409
r = c.post("/api/register", **J(name="Ravi", identifier="+91 98765-43210", password="secret1")); assert r.status_code == 201; print("phone register ok")
assert c.post("/api/register", **J(name="Bad", identifier="12", password="secret1")).status_code == 400
assert c.post("/api/login", **J(identifier="+919876543210", password="wrong")).status_code == 401
r = c.post("/api/login", **J(identifier="919876543210", password="secret1", device="Phone")); assert r.status_code == 200; print("phone login with/without + ok")
r = c.post("/api/login", **J(identifier="+919876543210", password="secret1", device="Phone Android")); assert r.status_code == 200; PT = r.json["token"]
r = c.post("/api/login", **J(identifier="meena@mail.com", password="secret1", device="Phone Android")); T2 = r.json["token"]; H = lambda t: {"Authorization": "Bearer " + t}
assert c.get("/api/protection", headers=H(T1)).json["enabled"] is True
c.put("/api/protection", headers=H(T1), json={"enabled": False, "categories": {"adult": False}})      # switch OFF on the laptop ...
s = c.get("/api/protection", headers=H(T2)).json                                                         # ... the phone sees it
print("phone sees enabled =", s["enabled"], "| adult =", s["categories"]["adult"], "| devices:", [(d["name"], d["online"]) for d in s["devices"]])
assert s["enabled"] is False and s["categories"]["adult"] is False
assert c.get("/api/protection").status_code == 401 and c.get("/api/protection", headers=H("bad")).status_code == 401
c.post("/api/events", headers=H(T1), json={"kind": "adult", "level": "HIGH", "host": "example.com", "text": "18+ page"}); print("events:", len(c.get("/api/events", headers=H(T1)).json))
print("ALL SERVER TESTS PASSED")
