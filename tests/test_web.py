import base64
import io

import pytest

flask = pytest.importorskip("flask")

from pqc_compass.web import create_app


@pytest.fixture
def client(tmp_path):
    return create_app(tmp_path, users={}).test_client()


def _upload(client, path, url="/assess", **extra):
    return client.post(url, data={"file": (io.BytesIO(path.read_bytes()), path.name), **extra},
                       content_type="multipart/form-data")


def test_upload_report_and_history(client, example_path, example_later_path):
    r = _upload(client, example_path)
    assert r.status_code == 303
    r2 = _upload(client, example_later_path)
    loc = r2.headers["Location"]
    page = client.get(loc)
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    for text in ("Crypto-agility: the end goal", "Journey: every assessment cycle", "Remediation per system", "Downloads"):
        assert text in html
    hist = client.get("/api/org/nile-example-bank/history").get_json()
    assert [h["assessment_date"] for h in hist] == ["2026-12-03", "2027-06-03"]
    assert hist[1]["readiness_pct"] > hist[0]["readiness_pct"]
    assert hist[1]["agility_score"] > hist[0]["agility_score"]


def test_cbom_upload_via_api(client, example_path, tmp_path):
    from pqc_compass.pipeline import run

    res = run(example_path, tmp_path / "out")
    r = _upload(client, res.files["cbom"], url="/api/assess", organization="CBOM Org")
    j = r.get_json()
    assert r.status_code == 200, j
    assert j["organization"] == "CBOM Org"
    assert j["summary"]["readiness_pct"] == res.assessment.summary()["readiness_pct"]
    assert client.get(j["report_url"].split("localhost", 1)[1] + "/file/input.json").status_code == 200


def test_bad_upload_and_downloads(client, example_path):
    r = client.post("/assess", data={"file": (io.BytesIO(b"assets: [1"), "bad.yaml")}, content_type="multipart/form-data")
    assert r.status_code == 400 and "Could not assess" in r.get_data(as_text=True)
    loc = _upload(client, example_path).headers["Location"]
    assert client.get(loc + "/file/cbom.cdx.json").status_code == 200
    assert client.get(loc + "/file/pqc-compass.db").status_code == 404
    assert client.get(loc + "/file/..%2F..%2Fpqc-compass.db").status_code == 404
    assert client.get("/org/nope/run/1").status_code == 404


def test_cross_origin_post_refused(client, example_path):
    r = client.post("/example", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_basic_auth(tmp_path):
    c = create_app(tmp_path, users={"risk": "s3cret"}).test_client()
    assert c.get("/").status_code == 401
    token = base64.b64encode(b"risk:s3cret").decode()
    assert c.get("/", headers={"Authorization": f"Basic {token}"}).status_code == 200


def test_break_simulation_page(client):
    loc = client.post("/example").headers["Location"]
    html = client.get(loc).get_data(as_text=True)
    assert "Prepare for the break" in html and "Third-party / vendor risk" in html
    page = client.get(loc + "/simulate?scenario=rsa")
    assert page.status_code == 200 and "Emergency replacement order" in page.get_data(as_text=True)
    md = client.get(loc + "/simulate/crqc/playbook.md")
    assert md.status_code == 200 and md.get_data(as_text=True).startswith("# Emergency crypto replacement playbook")
    assert client.get(loc + "/simulate?scenario=nope").status_code == 404


def test_bi_api_and_excel(client):
    loc = client.post("/example").headers["Location"]
    assert client.get(loc + "/file/results.xlsx").status_code == 200
    assert client.get(loc + "/file/bi-data.zip").status_code == 200
    latest = client.get("/api/org/nile-example-bank/bi/systems.json").get_json()
    assert {r["assessment_date"] for r in latest} == {"2027-06-03"} and len(latest) == 12
    every = client.get("/api/org/nile-example-bank/bi/systems.csv?scope=all").get_data(as_text=True).splitlines()
    assert every[0].startswith("organization,assessment_date,asset_id") and len(every) == 1 + 24
    hist = client.get("/api/org/nile-example-bank/bi/history.json").get_json()
    assert [h["assessment_date"] for h in hist] == ["2026-12-03", "2027-06-03"]
    z = client.get("/api/org/nile-example-bank/bi.zip")
    assert z.status_code == 200 and z.data[:2] == b"PK"
    assert client.get("/api/org/nile-example-bank/bi/nope.csv").status_code == 404


def test_live_excel_downloads(client):
    import io

    from openpyxl import load_workbook

    t = client.get("/template.xlsx")
    assert t.status_code == 200 and t.data[:2] == b"PK"
    assert "Download the Excel assessment" in client.get("/").get_data(as_text=True)
    loc = client.post("/example").headers["Location"]
    r = client.get(loc + "/file/assessment.xlsx")
    assert r.status_code == 200
    wb = load_workbook(io.BytesIO(r.data))
    assert wb["Systems"]["A5"].value and wb["Settings"]["B5"].value.startswith("Repeat")  # second run of the example
