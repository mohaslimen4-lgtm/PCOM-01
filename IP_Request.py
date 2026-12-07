"""
Test the ORIGINAL /predict endpoint from any computer - nothing to do on the VM.

How it works: the VM cannot reach your computer, so this script uses the free
public service webhook.site as a "mailbox":
  1. Creates one URL on webhook.site that returns your test CSV (VM downloads from it)
  2. The same URL collects the upload                            (VM uploads the prediction to it)
  3. Calls POST /predict on the VM with those two URLs
  4. Checks URL #2 until the prediction arrives, then prints it

Needs: the VM must have internet access.
Note: your test CSV and the prediction pass through webhook.site (a public third-party service).

Usage:
    python test_remote.py xz.csv
"""
import sys
import time
import requests

VM_URL = "http://172.17.72.112:8000"
HOOK = "https://webhook.site"
WAIT_SECONDS = 120

csv_file = sys.argv[1] if len(sys.argv) > 1 else "test.csv"
with open(csv_file, "r", encoding="utf-8") as f:
    csv_text = f.read()


def new_hook_url(content, content_type):
    for attempt in range(5):
        r = requests.post(f"{HOOK}/token", json={
        "default_status": 200,
        "default_content": content,
        "default_content_type": content_type,
            "cors": False,
        }, headers={"Accept": "application/json"}, timeout=30)
        if r.status_code != 429:
            break
        print("webhook.site says 'too many requests', waiting 20s...")
        time.sleep(20)
    r.raise_for_status()
    return r.json()["uuid"]


def extract_csv(body):
   
    if "\r\n\r\n" in body and body.lstrip().startswith("--"):
        part = body.split("\r\n\r\n", 1)[1]
        return part.rsplit("\r\n--", 1)[0]
    return body


def read_upload(token, req):
    
    rid = req.get("uuid")
   
    for info in (req.get("files") or {}).values():
        fid = info.get("id") if isinstance(info, dict) else None
        if fid:
            r = requests.get(f"{HOOK}/token/{token}/request/{rid}/download/{fid}", timeout=30)
            if r.ok and r.text.strip():
                return r.text.strip()
    
    r = requests.get(f"{HOOK}/token/{token}/request/{rid}/raw", timeout=30)
    if r.ok and r.text.strip():
        return extract_csv(r.text).strip()
    # c) content / form fields
    if (req.get("content") or "").strip():
        return extract_csv(req["content"]).strip()
    if req.get("request"):
        return str(req["request"])
    # d) nothing found - show everything so we can see where it is
    import json
    return "Could not find the file. Full request from webhook.site:\n" + json.dumps(req, indent=2)[:3000]



hook_id = new_hook_url(csv_text, "text/csv")
download_id = upload_id = hook_id
payload = {
    "testdata_download_endpoint": f"{HOOK}/{hook_id}",
    "prediction_upload_endpoint": f"{HOOK}/{hook_id}",
}

# 3) health + predict
r = requests.get(f"{VM_URL}/health", timeout=10)
print("Health:", r.status_code, r.text)
r = requests.post(f"{VM_URL}/predict", json=payload, timeout=30)
print("POST /predict ->", r.status_code, r.text)

# 4) wait for the prediction (rate-limit friendly polling)
print(f"Waiting up to {WAIT_SECONDS}s for the prediction...")
start = time.time()
while time.time() - start < WAIT_SECONDS:
    time.sleep(5)
    r = requests.get(f"{HOOK}/token/{upload_id}/requests",
                     params={"sorting": "newest"},
                     headers={"Accept": "application/json"}, timeout=30)
    if r.status_code != 200:
        continue  # rate limited or temporary error - just try again
    posts = [x for x in r.json().get("data", []) if x.get("method") == "POST"]
    if posts:
        print("\n========== PREDICTION FROM VM ==========")
        print(read_upload(upload_id, posts[0]))
        print("========================================")
        sys.exit(0)

# Nothing came back - did the VM at least download the test data?
r = requests.get(f"{HOOK}/token/{download_id}/requests",
                 headers={"Accept": "application/json"}, timeout=30)
if any(x.get("method") == "GET" for x in r.json().get("data", [])):
    print("The VM downloaded the test data but sent no prediction -> the model hit an error.")
    print("See it on the VM with: sudo docker logs --tail 30 ml-api")
else:
    print("The VM never downloaded the test data -> the VM/container has no internet access.")