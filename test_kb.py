"""Offline checks. Uses synthetic fixtures and a temporary configuration only."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent

def access_signature(raw):
    """Compare a file DACL for this test, allowing only the AI bookkeeping bit."""
    header, start, entries = raw.strip().partition(b"(")
    if not header.startswith(b"D:") or not start or not entries.endswith(b")"):
        raise ValueError("Expected a nonempty file DACL")
    # Keep protection (P), inheritance request (AR), ACE ordering and all ACE flags.
    return header.replace(b"AI", b"", 1), entries

def load_module(path):
    spec = importlib.util.spec_from_file_location("kb", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def fixture(release="20.1"):
    rows = [("T1059.001","PowerShell"), ("T1033","System Owner/User Discovery"),
            ("T1098.007","Additional Local or Domain Groups"),("T1560.001","Archive via Utility"),
            ("T1560.002","Archive via Library"),("T1070.001","Clear Windows Event Logs"),
            ("T1685.005","Clear Windows Event Logs"),("T1111","Test deprecated")]
    rows.extend(("T"+str(i),"Placeholder") for i in range(5000,5400))
    objects = [{"type":"x-mitre-collection","name":"Enterprise ATT&CK","x_mitre_version":release}]
    for key, name in rows:
        objects.append({"id":"attack-pattern--"+key,"name":name,"type":"attack-pattern",
            "revoked":key == "T1070.001","x_mitre_deprecated":key == "T1111",
            "external_references":[{"source_name":"mitre-attack","external_id":key}],
            "x_mitre_domains":["enterprise-attack"],"description":"synthetic test data"})
    objects.append({"type":"relationship","relationship_type":"revoked-by",
                    "source_ref":"attack-pattern--T1070.001","target_ref":"attack-pattern--T1685.005"})
    return json.dumps({"type":"bundle","objects":objects}).encode()

def prepare(folder):
    base = Path(folder)/"Тест с пробелом #1"
    base.mkdir()
    kb = load_module(shutil.copyfile(HERE/"kb.py",base/"kb.py"))
    kb.CONFIG = base/"profile"/"mcp.json"
    file = base/"demo.json"
    file.write_bytes(fixture())
    kb.update(file)
    return kb,file

class Tests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.kb,self.file = prepare(d.name)

    def test_lookup(self):
        for key in ["T1059.001","T1033","T1098.007","T1560.001","T1685.005"]:
            r = self.kb.tool("attack_lookup",{"id":key.lower()})
            self.assertEqual(r["record"]["state"],"active")
        self.assertEqual(self.kb.tool("attack_lookup",{"id":"T1070.001"})["replaced_by"]["id"],"T1685.005")
        self.assertEqual(self.kb.tool("attack_lookup",{"id":"T1111"})["record"]["state"],"deprecated")
        self.assertEqual(self.kb.tool("attack_lookup",{"id":"T0000"})["record"]["state"],"not_found")

    def test_search(self):
        for q,target in [("очистка журнала безопасности 1102","T1685.005"),("whoami.exe","T1033"),
                         ("7-Zip","T1560.001"),("PowerShell","T1059.001"),("добавление в доменную группу","T1098.007")]:
            rows = self.kb.tool("attack_search",{"query":q})["candidates"]
            self.assertEqual(rows[0]["id"],target)
            self.assertTrue(all(r["state"]=="active" for r in rows))
        with self.assertRaises(ValueError):
            self.kb.tool("attack_search",{"query":"query","limit":1000})
        with self.assertRaises(ValueError):
            self.kb.tool("attack_lookup",{"id":"T1033 OR 1=1"})

    def test_reject_bad(self):
        before = self.kb.DB.read_bytes()
        for raw in [b'{}',b'bad',fixture("19.0"),b'{"type":"bundle","objects":[]}']:
            self.file.write_bytes(raw)
            with self.assertRaises(ValueError):
                self.kb.update(self.file)
            self.assertEqual(before,self.kb.DB.read_bytes())
        with patch.object(self.kb,"source",return_value=fixture("20.2")),patch.object(self.kb,"create_index",side_effect=OSError):
            with self.assertRaises(OSError):
                self.kb.update()
        self.assertEqual(before,self.kb.DB.read_bytes())

    def test_backup(self):
        before = self.kb.DB.read_bytes()
        self.file.write_bytes(fixture("20.2"))
        self.kb.update(self.file)
        self.assertEqual(before,self.kb.DB.with_suffix(".previous.sqlite").read_bytes())
        self.assertEqual(self.kb.tool("kb_status",{})["release"],"20.2")

    def test_merge(self):
        c = self.kb.CONFIG
        c.parent.mkdir()
        original = {"mcpServers":{"exa-search":{"url":"https://example.invalid/"}},"other":["тест"]}
        old = json.dumps(original).encode("utf-8-sig")
        c.write_bytes(old)
        res = self.kb.setup()
        self.assertEqual(Path(res["backup"]).read_bytes(),old)
        obj = json.loads(c.read_bytes())
        obj["mcpServers"].pop("cybersec-kb")
        self.assertEqual(obj,original)
        self.assertFalse(self.kb.setup()["changed"])
        for data in [b'invalid',b'{"mcpServers":{"cybersec-kb":{}}}',b'{"a":1,"a":2}']:
            c.write_bytes(data)
            with self.assertRaises(ValueError):
                self.kb.setup()
            self.assertEqual(c.read_bytes(),data)

    def test_sibling_and_cleanup(self):
        kb = self.kb
        with self.assertRaises(RuntimeError):
            with kb.staging_file(kb.DB) as tmp:
                self.assertEqual(tmp.parent.resolve(),kb.DB.parent.resolve())
                self.assertTrue(tmp.exists())
                raise RuntimeError("simulated failure")
        self.assertFalse(tmp.exists())
        with patch.object(kb.tempfile,"TemporaryDirectory",side_effect=AssertionError("private ACL")):
            kb.setup()
            kb.update(self.file)
        self.assertFalse(list(kb.ROOT.rglob(".cybersec-*.tmp")))

    def test_config_failure(self):
        kb = self.kb
        kb.CONFIG.parent.mkdir()
        original = b'{"mcpServers":{}}'
        kb.CONFIG.write_bytes(original)
        with patch.object(kb,"commit_config",side_effect=PermissionError("blocked")):
            with self.assertRaises(PermissionError):
                kb.setup()
        self.assertEqual(kb.CONFIG.read_bytes(),original)
        self.assertFalse(list(kb.CONFIG.parent.glob(".cybersec-*.tmp")))

    def test_acl_regression(self):
        before = b"D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;OW)"
        after = b"D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;OW)"
        self.assertEqual(access_signature(before),access_signature(after))
        for old, new in [(b"D:AI",b"D:PAI"),(b"D:AI",b"D:ARAI"),(b"OW",b"WD"),
                         (b"FA",b"FR"),(b";ID;",b";;"),(b"(A;",b"(D;"),
                         (b"(A;ID;FA;;;OW)",b"")]:
            self.assertNotEqual(access_signature(before),access_signature(after.replace(old,new)))
        with self.assertRaises(ValueError):
            access_signature(b"")

    def test_check(self):
        kb = self.kb
        kb.setup()
        orig = kb.CONFIG.read_bytes(),kb.DB.read_bytes()
        with patch.object(kb,"source",side_effect=AssertionError("network")):
            self.assertTrue(kb.check()["ok"])
        self.assertEqual(orig,(kb.CONFIG.read_bytes(),kb.DB.read_bytes()))
        kb.CONFIG.write_text('{"mcpServers":{"cybersec-kb":{"command":"wrong"}}}', encoding="utf-8")
        with self.assertRaises(ValueError):
            kb.check()

    def test_dacl_inheritance(self):
        kb = self.kb
        # Real ACCESS_ALLOWED_ACE format, SYSTEM, Administrators, OWNER RIGHTS.
        import struct
        def grant(authority, *rids, flags=0x10, kind=0):
            sid = bytes([1, len(rids)]) + authority.to_bytes(6, "big")
            sid += b"".join(struct.pack("<I", rid) for rid in rids)
            return struct.pack("<BBHI", kind, flags, len(sid)+8, 0x1f01ff) + sid
        inherited = (grant(5,18), grant(5,32,544), grant(3,4))
        explicit = (grant(3,4,flags=0), grant(5,18,flags=0), grant(5,32,544,flags=0))
        mode, raw = kb._dacl_for_write((0, 2, inherited))
        self.assertEqual(mode, 0x20000004)
        self.assertEqual(raw, bytes.fromhex("0200080000000000"))
        self.assertEqual(kb._acl_entries(raw), (2, ()))
        local = (grant(5,18,flags=0,kind=1), *explicit, explicit[0])
        mode, raw = kb._dacl_for_write((0, 2, local + inherited))
        self.assertEqual(kb._acl_entries(raw), (2, local))
        mode, raw = kb._dacl_for_write((0x1000, 4, local + inherited))
        self.assertEqual(mode, 0x80000004)
        self.assertEqual(kb._acl_entries(raw), (4, local + inherited))
        for broken in (b"", raw[:-1], raw[:10]+b"\0\0"+raw[12:]):
            with self.assertRaises(ValueError):
                kb._acl_entries(broken)

    def test_config_dacl_repair(self):
        kb = self.kb
        original = b"D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;OW)"
        merged = b"D:(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)" + original[2:]
        before, changed = map(access_signature, (original, merged))
        self.assertNotEqual(before, changed)
        # Exercise the commit/rollback path on every OS with simulated Win32 calls.
        def replace(tmp, target, backup):
            os.rename(target, backup)
            os.rename(tmp, target)
        for case in ("same", "repair", "denied", "mismatch", "read_error"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as folder:
                tmp, target, backup = [Path(folder)/x for x in ("temp", "config", "bak")]
                tmp.write_bytes(b"new")
                target.write_bytes(b"old")
                readings = [before, changed, before]
                if case=="same":
                    readings[1] = before
                if case=="mismatch":
                    readings[2] = changed
                if case=="read_error":
                    readings[1] = PermissionError("read failed")
                with (patch.object(kb, "_replace_win_file", replace),
                      patch.object(kb, "_read_win_dacl", side_effect=readings),
                      patch.object(kb, "_write_win_dacl") as write):
                    if case=="denied":
                        write.side_effect = PermissionError("write failed")
                    if case in ("denied", "mismatch", "read_error"):
                        with self.assertRaises(OSError):
                            kb._commit_win_config(tmp, target, backup, b"old")
                        self.assertEqual(target.read_bytes(), b"old")
                    else:
                        kb._commit_win_config(tmp, target, backup, b"old")
                        self.assertEqual(target.read_bytes(), b"new")
                        self.assertEqual(backup.read_bytes(), b"old")
                    if case in ("same", "read_error"):
                        write.assert_not_called()
                    else:
                        write.assert_called_once_with(target, before)

    def test_config_dacl_concurrent_edit(self):
        kb = self.kb
        target, tmp, backup = (kb.ROOT / name for name in ("config", "temp", "bak"))
        target.write_bytes(b"old")
        tmp.write_bytes(b"new")
        def replace(tmp, target, backup):
            os.rename(target, backup)
            os.rename(tmp, target)
            target.write_bytes(b"another editor")
        with (patch.object(kb, "_replace_win_file", replace),
              patch.object(kb, "_read_win_dacl", side_effect=["original", "changed"]),
              patch.object(kb, "_write_win_dacl") as write):
            with self.assertRaises(OSError):
                kb._commit_win_config(tmp, target, backup, b"old")
            write.assert_not_called()
        self.assertEqual(target.read_bytes(), b"another editor")
        self.assertEqual(backup.read_bytes(), b"old")

    @unittest.skipUnless(sys.platform=="win32","Windows DACL test")
    def test_windows_acl(self):
        # Only inspect synthetic files under the temporary test directory.
        def acl(p):
            # Windows PowerShell 5.1 can read the DACL via .NET Framework
            # even when the Get-Acl module cannot be autoloaded on a CI runner.
            cmd = (
                "$ErrorActionPreference = 'Stop'; "
                "$section = [System.Security.AccessControl.AccessControlSections]::Access; "
                "$acl = [System.IO.File]::GetAccessControl($env:KB_TEST_ACL_PATH, $section); "
                "$acl.GetSecurityDescriptorSddlForm($section)"
            )
            return subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd],
                env={**os.environ, "KB_TEST_ACL_PATH": str(p)},
                timeout=30,
            ).strip()
        kb = self.kb
        kb.CONFIG.parent.mkdir()
        kb.CONFIG.write_text('{"mcpServers":{}}', encoding="utf-8")
        original = acl(kb.CONFIG)
        self.assertTrue(original)
        result = kb.setup()
        self.assertEqual(access_signature(original),access_signature(acl(kb.CONFIG)))
        self.assertEqual(access_signature(original),access_signature(acl(Path(result["backup"]))))
        reference = kb.DB.parent/"ordinary.txt"
        reference.write_text("test", encoding="utf-8")
        self.assertEqual(access_signature(acl(reference)),access_signature(acl(kb.DB)))

    def test_stdio(self):
        cfg = self.kb.registration()
        calls = [("initialize",{"protocolVersion":"2025-06-18"}),("notifications/initialized",{}),
                 ("tools/list",{}),("tools/call",{"name":"kb_status"}),
                 ("tools/call",{"name":"attack_search","arguments":{"query":"очистка журнала"}}),
                 ("tools/call",{"name":"update"}),("ping",{})]
        messages = []
        for i,(method,p) in enumerate(calls):
            msg = {"jsonrpc":"2.0","method":method,"params":p}
            if i!=1:
                msg["id"]=i
            messages.append(json.dumps(msg,ensure_ascii=False))
        result = subprocess.run([cfg["command"],*cfg["args"]],input=("\n".join(messages)+"\n").encode(),
                                capture_output=True,timeout=15,check=True)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(rows),6)
        self.assertEqual(rows[0]["result"]["protocolVersion"],"2025-06-18")
        self.assertEqual(len(rows[1]["result"]["tools"]),28)
        self.assertIn("T1685.005",rows[3]["result"]["content"][0]["text"])
        self.assertIn("error",rows[4])
        self.assertEqual(rows[-1]["result"],{})

    def test_offline(self):
        with patch.object(self.kb,"source",side_effect=AssertionError("no network")):
            self.kb.setup()
            self.kb.tool("attack_search",{"query":"whoami"})
            self.kb.DB.unlink()
            self.assertFalse(self.kb.tool("kb_status",{})["ready"])
            self.assertFalse(self.kb.DB.exists())


# Synthetic public-schema fragments only. No real user profile or network.
import gzip
import hashlib
import zipfile
import argparse
import sqlite3

def fixture_catalogs(folder):
    path = Path(folder)
    def xml_item(group,tag,num):
        return f'<{group}><{tag} ID="{num}" Name="Synthetic {tag}" Status="Draft"><Description>Example</Description></{tag}></{group}>'
    xml = '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Version="4.20" Date="2026-01-20">'
    xml += xml_item("Weaknesses","Weakness",79)+xml_item("Categories","Category",99)+xml_item("Views","View",100)
    xml += '</Weakness_Catalog>'
    with zipfile.ZipFile(path/"cwec_latest.xml.zip","w") as f:
        f.writestr("cwe.xml",xml)
    def record(i,state):
        return {"cveMetadata":{"cveId":i,"state":state,"dateUpdated":"2025-07-01T12:00:00.000Z"},
                "containers":{"cna":{"descriptions":[{"lang":"en","value":"Synthetic. Test data only."}],
                    "affected":[{"vendor":"Demo","product":"Example"}],
                    "problemTypes":[{"descriptions":[{"cweId":"CWE-79"}]}],
                    "metrics":[{"cvssV3_1":{"baseScore":4.2,"version":"3.1"}}]}}}
    with zipfile.ZipFile(path/"cvelistV5-main.zip","w") as f:
        for key,status in [("CVE-2021-44228","PUBLISHED"),("CVE-2021-55555","REJECTED")]:
            f.writestr("cvelistV5-main/cves/2021/44xxx/"+key+".json",json.dumps(record(key,status)))
        f.writestr("cvelistV5-main/cves/delta.json","{}")
    def nvd_record(key):
        return {"cve":{"id":key,"vulnStatus":"Analyzed",
              "descriptions":[{"lang":"en","value":"Пример, не реальные данные"}],
              "metrics":{"cvssMetricV40":[{"source":"Demo","cvssData":{"baseScore":0.0,"version":"4.0"}}]},
              "weaknesses":[{"description":[{"value":"CWE-79"},{"value":"NVD-CWE-noinfo"}]}],
              "configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:demo:test:*:*:*:*:*:*:*:*","vulnerable":True},
                            {"criteria":"cpe:2.3:a:skip:platform:*:*:*:*:*:*:*:*","vulnerable":False}]}]}]}}
    for year in [2002,2021]:
        data = [nvd_record("CVE-1999-1111")] if year==2002 else [nvd_record("CVE-2021-44228")]
        if year==2021:
            data.extend(nvd_record("CVE-2021-"+str(i)) for i in range(10000,10650))
        raw=json.dumps({"version":"2.0","vulnerabilities":data},ensure_ascii=False).encode()
        base=path/f"nvdcve-2.0-{year}"
        Path(str(base)+".json.gz").write_bytes(gzip.compress(raw))
        Path(str(base)+".meta").write_text(
            "lastModifiedDate:2026-01-31T15:01:09Z\nsize:"+str(len(raw))+"\nsha256:"+hashlib.sha256(raw).hexdigest().upper()+"\n")
    return path

class CatalogTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.kb,self.stix = prepare(d.name)
        self.folder = fixture_catalogs(d.name)
        self.kb.MIN_ROWS = {"cwe":1,"cve":1,"nvd":1}
        guard = patch.object(self.kb,"fetch_file",side_effect=AssertionError("Unexpected download"))
        guard.start()
        self.addCleanup(guard.stop)

    def populate(self):
        for name in ("cve","cwe","nvd"):
            self.kb.refresh_one(name,self.folder,2021 if name=="nvd" else None)

    def test_catalogs(self):
        kb = self.kb
        self.populate()
        cve = kb.tool("cve_lookup",{"id":"cve-2021-44228"})["record"]
        self.assertEqual(cve["affected_sample"],["Demo / Example"])
        self.assertEqual(cve["cwe"],["CWE-79"])
        self.assertEqual(cve["cvss"][0]["version"],"3.1")
        bad=kb.catalog_lookup("cve","CVE-2021-55555")["record"]
        self.assertEqual(bad["status"],"REJECTED")
        self.assertNotIn("cvss",bad)
        for num,expected in [(79,"weakness"),(99,"category"),(100,"view")]:
            self.assertEqual(kb.catalog_lookup("cwe","CWE-"+str(num))["record"]["kind"],expected)
        nvd=kb.catalog_lookup("nvd","CVE-2021-44228")["record"]
        self.assertEqual(nvd["cvss"][0]["base"],0)
        self.assertEqual(nvd["product_sample"],["demo / test"])
        self.assertEqual(nvd["cwe"],["CWE-79"])
        self.assertEqual(kb.catalog_status()["nvd"]["total"],651)
        self.assertEqual(kb.catalog_lookup("nvd","CVE-2021-10649")["state"],"found")

    def test_manual_download_adapter(self):
        # Simulate the three public hosts without a network connection.
        kb = self.kb
        calls = []
        def download(url,path,limit):
            calls.append(url)
            name = {kb.CVE_URL:"cvelistV5-main.zip",kb.CWE_URL:"cwec_latest.xml.zip"}.get(url,url.rsplit("/",1)[1])
            shutil.copyfile(self.folder/name,path)
        args = argparse.Namespace(only="vulns",from_dir=None,years="2021",file=None)
        def stream(url,*a):
            calls.append(url)
            return WebReply((self.folder/"cvelistV5-main.zip").read_bytes())
        with patch.object(kb,"fetch_file",side_effect=download),patch.object(kb,"log"),patch.object(kb,"cve_request",side_effect=stream):
            self.assertTrue(kb.refresh(args)["ok"])
            self.assertEqual(len(calls),4)
            self.assertTrue(kb.refresh(args)["ok"])
            self.assertEqual(len(calls),7)

    def test_states_and_input(self):
        kb = self.kb
        self.assertEqual(kb.catalog_lookup("cve","CVE-2021-0001")["state"],"not_loaded")
        self.populate()
        self.assertEqual(kb.catalog_lookup("nvd","CVE-2022-0001")["state"],"not_loaded")
        self.assertEqual(kb.catalog_lookup("nvd","CVE-2021-0001")["state"],"not_found")
        self.assertEqual(kb.catalog_lookup("cwe","CWE-99999")["state"],"not_found")
        for k,q in [("cve","CVE-2021-44228' OR 1"),("cwe","../data"),("nvd",None)]:
            with self.assertRaises(ValueError):
                kb.tool(k+"_lookup",{"id":q})
        with self.assertRaises(ValueError):
            kb.tool("update",{})

    def test_digest_and_skip(self):
        kb = self.kb
        self.populate()
        db = kb.catalog_path("nvd",2021)
        old = db.read_bytes()
        gz = self.folder/"nvdcve-2.0-2021.json.gz"
        gz.unlink()
        self.assertTrue(kb.refresh_one("nvd",self.folder,2021)["unchanged"])
        fixture_catalogs(self.folder)
        meta = self.folder/"nvdcve-2.0-2021.meta"
        meta.write_text(meta.read_text().split("sha256:")[0]+"sha256:"+"0"*64)
        with self.assertRaises(ValueError):
            kb.refresh_one("nvd",self.folder,2021)
        self.assertEqual(old,db.read_bytes())
        gz.write_bytes(b"broken")
        with self.assertRaises(OSError):
            kb.refresh_one("nvd",self.folder,2021)
        self.assertEqual(old,db.read_bytes())

    def test_years(self):
        kb = self.kb
        self.assertEqual(kb.years_arg("2002,2020-2021,2021"),[2021,2020,2002])
        with self.assertRaises(ValueError):
            kb.years_arg("2001-2030")
        kb.refresh_one("nvd",self.folder,2002)
        self.assertEqual(kb.catalog_lookup("nvd","CVE-1999-1111")["state"],"found")

    def test_offline_mcp_probe(self):
        kb = self.kb
        self.populate()
        kb.setup()
        self.assertTrue(kb.check()["all_probes_found"])
        kb.DB.unlink()
        self.assertFalse(kb.tool("kb_status",{})["ready"])
        self.assertEqual(kb.tool("cwe_lookup",{"id":"CWE-79"})["state"],"found")

    def test_failed_partial_and_rollback(self):
        kb = self.kb
        attack = kb.DB.read_bytes()
        args = argparse.Namespace(only="vulns",from_dir=self.folder,years="2021,2022",file=None)
        with patch.object(kb,"log"):
            out = kb.refresh(args)
        self.assertFalse(out["ok"])
        self.assertEqual(list(out["errors"]),["nvd-2022"])
        self.assertEqual(kb.DB.read_bytes(),attack)
        old = kb.catalog_path("cve").read_bytes()
        zip_path = self.folder/"cvelistV5-main.zip"
        zip_path.write_bytes(b"broken")
        with self.assertRaises(zipfile.BadZipFile):
            kb.refresh_one("cve",self.folder)
        self.assertEqual(kb.catalog_path("cve").read_bytes(),old)
        with zipfile.ZipFile(self.folder/"cwec_latest.xml.zip","w") as z:
            z.writestr("bad.xml","<!DOCTYPE x><x />")
        with self.assertRaises(ValueError):
            kb.refresh_one("cwe",self.folder)


import io
import threading
import time

class WebReply(io.BytesIO):
    def __init__(self,data,code=200,**kwargs):
        super().__init__(data)
        self.status=code
        self.headers={"Content-Length":str(len(data)),**kwargs}

class TransportTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        self.kb,_=prepare(d.name)
        self.kb.CHUNK=8192
        self.kb.MIN_ROWS["cve"]=1
        self.file=self.root/"archive.zip"
        self.raw=(fixture_catalogs(self.root)/"cvelistV5-main.zip").read_bytes()
        blob=io.BytesIO()
        with zipfile.ZipFile(blob,"w") as archive:
            archive.writestr("inner.zip",self.raw)
            archive.writestr("pad",b"."*65536)
        self.data=blob.getvalue()
        self.meta=dict(source="https://github.com/CVEProject/cvelistV5/releases/download/tag/2026-01-01_all_CVEs_at_midnight.zip.zip",
                       sha256=hashlib.sha256(self.data).hexdigest(),bytes=len(self.data),baseline="2026-01-01")
        self.requests=[]
        guard=patch.object(self.kb,"log")
        guard.start()
        self.addCleanup(guard.stop)

    def reply(self,url,byte_range=None,etag=None):
        self.requests.append(byte_range)
        if not byte_range:
            return WebReply(self.data)
        a,b=byte_range
        return WebReply(self.data[a:b+1],206,**{"Content-Range":f"bytes {a}-{b}/{len(self.data)}","ETag":'"strong"'})

    def test_concurrent_and_resume(self):
        kb=self.kb
        def interrupted(url,byte_range=None,etag=None):
            if byte_range[0]==kb.CHUNK:
                raise ValueError("simulated disconnect")
            return self.reply(url,byte_range,etag)
        with patch.object(kb,"cve_request",side_effect=interrupted):
            with self.assertRaises(ValueError):
                kb.cve_download(self.meta,1,self.file)
        self.assertFalse(self.file.exists())
        self.assertTrue(list(self.root.glob("parts-*/*.part")))
        threads=set()
        barrier=threading.Barrier(4,timeout=8)
        def parallel(url,byte_range,etag=None):
            if byte_range!=(0,0) and threading.get_ident() not in threads:
                threads.add(threading.get_ident())
                barrier.wait()
            return self.reply(url,byte_range,etag)
        self.requests.clear()
        with patch.object(kb,"cve_request",side_effect=parallel):
            kb.cve_download(self.meta,4,self.file)
        self.assertEqual(len(threads),4)
        self.assertNotIn((0,kb.CHUNK-1),self.requests)
        self.assertEqual(self.file.read_bytes(),self.data)
        with patch.object(kb,"cve_request",side_effect=AssertionError("cache miss")):
            kb.cve_download(self.meta,4,self.file)

    def test_wrong_range(self):
        def wrong(url,byte_range,etag=None):
            if byte_range==(0,0):
                return self.reply(url,byte_range)
            return WebReply(b"ignored")
        self.file.write_bytes(b"old")
        with patch.object(self.kb,"cve_request",side_effect=wrong):
            with self.assertRaises(ValueError):
                self.kb.cve_download(self.meta,2,self.file)
        self.assertEqual(self.file.read_bytes(),b"old")

    def test_bad_digest(self):
        with patch.object(self.kb,"cve_request",side_effect=self.reply):
            with self.assertRaises(ValueError):
                self.kb.cve_download(dict(self.meta,sha256="0"*64),2,self.file)
        self.assertFalse(self.file.exists())
        self.assertFalse(list(self.root.glob("parts-*/*.part")))

    def test_fallback(self):
        with patch.object(self.kb,"cve_request",return_value=WebReply(self.data)) as req:
            self.kb.cve_download(self.meta,4,self.file)
            self.assertEqual(req.call_count,1)
        self.assertEqual(self.file.read_bytes(),self.data)

    def test_main_weak_tag(self):
        def weak(url,byte_range=None,etag=None):
            r=self.reply(url,byte_range,etag)
            r.headers["ETag"]='W/"weak"'
            return r
        with patch.object(self.kb,"cve_request",side_effect=weak):
            self.kb.cve_download(dict(source=self.kb.CVE_URL),4,self.file)
        self.assertEqual(self.requests,[(0,0),None])
        self.assertEqual(self.file.read_bytes(),self.data)

    def test_release_nested(self):
        kb=self.kb
        def api(url,byte_range=None,etag=None):
            if url==kb.RELEASES:
                link=self.meta["source"]
                return WebReply(json.dumps([{"assets":[{"name":"delta.zip"},{"name":link.split("/")[-1],
                   "browser_download_url":link,"size":len(self.data),"digest":"sha256:"+self.meta["sha256"]}]}]).encode())
            return self.reply(url,byte_range,etag)
        with patch.object(kb,"cve_request",side_effect=api):
            self.assertEqual(kb.refresh_cve("release",4)["total"],2)
            self.assertTrue(kb.refresh_cve("release",4)["unchanged"])
        self.assertEqual(kb.catalog_lookup("cve","CVE-2021-44228")["state"],"found")

    def test_nvd_years_run_together(self):
        kb=self.kb
        barrier=threading.Barrier(2,timeout=8)
        impl=kb.refresh_one
        def overlap(*args):
            barrier.wait()
            return impl(*args)
        args=argparse.Namespace(only="nvd",from_dir=self.root,years="2002,2021",file=None,threads=2)
        with patch.object(kb,"refresh_one",side_effect=overlap):
            self.assertTrue(kb.refresh(args)["ok"])
        self.assertEqual(kb.catalog_status()["nvd"]["total"],652)


class RiskTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.kb,_=prepare(tmp.name)
        kb=self.kb
        self.key=kb.DIAGNOSTIC_CVE
        self.folder=kb.DB.parent/"downloads"
        self.folder.mkdir()
        kb.MIN_ROWS.update(cve=1,kev=1,epss=1,vulnrichment=1)
        self.csv=self.folder/kb.FEEDS["epss"][1]
        self.json=self.folder/kb.FEEDS["kev"][1]
        self.zip=self.folder/"cve-release.zip"
        self.kev={"count":1,"dateReleased":"2026-01-02T04:05:09.1234Z","catalogVersion":"2026.01.02",
            "vulnerabilities":[dict(cveID=self.key,vendorProject="Sample",product="A",vulnerabilityName="Example",
              dateAdded="2026-01-01",dueDate="2026-01-19",requiredAction="Update.",knownRansomwareCampaignUse="Unknown")]}
        self.json.write_text(json.dumps(self.kev))
        self.write_csv()
        self.adp=dict(providerMetadata=dict(orgId=kb.CISA_ORG,shortName="CISA-ADP"),
            metrics=[{"other":{"type":"ssvc","content":{"id":self.key,"version":"2.0.3","options":[{"Exploitation":"none"},{"Automatable":"no"},{"Technical Impact":"partial"}]}}},
                     {"cvssV3_1":{"baseScore":6.2,"version":"3.1"}}],
            problemTypes=[{"descriptions":[{"cweId":"CWE-20"}]}])
        self.doc={"cveMetadata":{"cveId":self.key,"state":"PUBLISHED"},"containers":{"cna":{},"adp":[self.adp]}}
        self.write_archive()
        self.index_cve()
        quiet=patch.object(kb,"log")
        quiet.start()
        self.addCleanup(quiet.stop)

    def write_csv(self,p="0.02",q="0.80",day="2026-01-02"):
        with gzip.open(self.csv,"wt",encoding="utf-8") as f:
            f.write(f"#model_version:v2025.03.14,score_date:{day}T00:00:00Z\ncve,epss,percentile\n{self.key},{p},{q}\n")

    def write_archive(self):
        import io
        raw=io.BytesIO()
        with zipfile.ZipFile(raw,"w") as z:
            z.writestr("cves/"+self.key+".json",json.dumps(self.doc))
        with zipfile.ZipFile(self.zip,"w") as z:
            z.writestr("bundle.zip",raw.getvalue())

    def index_cve(self):
        kb=self.kb
        kb.build_catalog("cve",self.zip,dict(sha256=kb.hash_file(self.zip),source="local",baseline="2026-01-02"))

    def run_risk(self,local=True):
        return self.kb.refresh(argparse.Namespace(only="risk",file=None,from_dir=self.folder if local else None,
                                             years=None,threads=3))

    def test_bundle_and_offline_check(self):
        kb=self.kb
        original=kb.catalog_path("cve").read_bytes()
        with patch.object(kb,"fetch_file",side_effect=AssertionError("network")),patch("socket.socket.connect",side_effect=AssertionError("network")):
            self.assertTrue(self.run_risk()["ok"])
            kb.setup()
            result=kb.check()
            self.assertTrue(result["risk_ready"])
            self.assertEqual(set(result["risk_probes"].values()),{"found"})
            self.assertEqual(len(result["tools"]),28)
            card=kb.tool("risk_lookup",{"id":self.key.lower()})
            self.assertEqual(card["kev"]["record"]["knownRansomwareCampaignUse"],"Unknown")
            self.assertEqual(card["epss"]["record"],{"epss":0.02,"percentile":0.8})
            self.assertEqual(card["cve"]["source_date"],"2026-01-02")
            section=card["vulnrichment"]["record"]["containers"][0]
            self.assertEqual(section["ssvc"][0]["options"]["Exploitation"],"none")
            self.assertEqual(section["cvss"][0]["base"],6.2)
            self.assertEqual(section["cwe"],["CWE-20"])
            self.assertEqual(kb.catalog_lookup("cve",self.key)["record"]["cvss"],[])
            self.assertEqual(kb.catalog_path("cve").read_bytes(),original)

    def test_network_adapter_and_cache(self):
        kb=self.kb
        calls=[]
        def fetch(url,path,limit):
            calls.append(url)
            shutil.copyfile(self.csv if url==kb.FEEDS["epss"][0] else self.json,path)
        with patch.object(kb,"fetch_file",side_effect=fetch),patch.object(kb,"cve_download",side_effect=AssertionError):
            self.assertTrue(self.run_risk(False)["ok"])
            self.assertCountEqual(calls,[v[0] for v in kb.FEEDS.values()])
            self.zip.unlink()
            self.assertTrue(all(r["unchanged"] for r in self.run_risk(False)["completed"].values()))

    def test_not_found_unloaded_and_error(self):
        kb=self.kb
        self.assertEqual(kb.risk_lookup(self.key)["epss"]["state"],"not_loaded")
        self.run_risk()
        self.assertTrue(all(kb.risk_lookup("CVE-2030-9999")[k]["state"]=="not_found" for k in kb.RISK))
        kb.catalog_path("kev").write_bytes(b"corrupt")
        result=kb.risk_lookup(self.key)
        self.assertEqual(result["kev"]["state"],"error")
        self.assertEqual(result["epss"]["state"],"found")
        for bad in ("CVE-20-1234","../../data","CVE-2021-44228 OR 1",None):
            with self.assertRaises(ValueError):
                kb.tool("risk_lookup",{"id":bad})
        with self.assertRaises(ValueError):
            kb.tool("risk_lookup",{"id":self.key,"url":"https://example.invalid/"})

    def test_epss_validation_and_backup(self):
        kb=self.kb
        self.write_csv("0","1")
        kb.refresh_one("epss",self.folder)
        p=kb.catalog_path("epss")
        old=p.read_bytes()
        for v in ("NaN","-0.10","1.1","Inf","x"):
            self.write_csv(v)
            with self.assertRaises(ValueError):
                kb.refresh_one("epss",self.folder)
        self.write_csv(day="2025-12-01")
        with self.assertRaises(ValueError):
            kb.refresh_one("epss",self.folder)
        self.assertEqual(p.read_bytes(),old)
        self.write_csv(day="2026-01-03")
        kb.refresh_one("epss",self.folder)
        self.assertEqual(p.with_suffix(".previous.sqlite").read_bytes(),old)
        self.csv.write_bytes(self.csv.read_bytes()[:-5])
        with self.assertRaises((OSError,EOFError)):
            kb.refresh_one("epss",self.folder)

    def test_bad_kev_and_partial_refresh(self):
        kb=self.kb
        kb.refresh_one("kev",self.folder)
        old=kb.catalog_path("kev").read_bytes()
        self.kev["count"]=2
        self.json.write_text(json.dumps(self.kev))
        result=self.run_risk()
        self.assertFalse(result["ok"])
        self.assertEqual(set(result["errors"]),{"kev"})
        self.assertEqual(set(result["completed"]),{"epss","vulnrichment"})
        self.kev["vulnerabilities"]*=2
        self.json.write_text(json.dumps(self.kev))
        with self.assertRaises(sqlite3.IntegrityError):
            kb.refresh_one("kev",self.folder)
        self.assertEqual(kb.catalog_path("kev").read_bytes(),old)
        self.assertFalse(list(kb.DB.parent.glob(".cybersec-*.tmp*")))

    def test_adp_provider_and_rejected(self):
        kb=self.kb
        self.adp["providerMetadata"]["orgId"]="different"
        self.assertIsNone(kb.adp_row(self.doc))
        self.adp["providerMetadata"]["orgId"]=kb.CISA_ORG
        self.adp["metrics"][0]["other"]["content"]["id"]="CVE-2020-1000"
        self.assertEqual(kb.adp_row(self.doc)["containers"][0]["ssvc"],[])
        self.doc["cveMetadata"]["state"]="REJECTED"
        self.assertIsNone(kb.adp_row(self.doc))
        self.write_archive()
        self.index_cve()
        self.assertIn("warning",kb.risk_lookup(self.key))

    def test_wrong_zip_and_stale_index(self):
        kb=self.kb
        self.doc["cveMetadata"]["dateUpdated"]="2026-01-03"
        self.write_archive()
        with self.assertRaises(ValueError):
            kb.refresh_adp()
        self.index_cve()
        kb.refresh_adp()
        self.doc["cveMetadata"]["dateUpdated"]="2026-01-04"
        self.write_archive()
        self.index_cve()
        self.assertEqual(kb.risk_lookup(self.key)["vulnrichment"]["state"],"stale")
        self.assertFalse(kb.catalog_status()["vulnrichment"]["ready"])
        kb.refresh_adp()
        self.assertTrue(kb.catalog_status()["vulnrichment"]["matches_cve"])

    def test_update_all_local(self):
        kb=self.kb
        fixture_catalogs(self.folder)
        (self.folder/"cvelistV5-main.zip").unlink()
        (self.folder/"enterprise-attack.json").write_bytes(fixture())
        kb.MIN_ROWS.update(nvd=1,cwe=1)
        kb.MIN_ROWS["bdu"]=1
        bdu_fixture(self.folder)
        args=argparse.Namespace(only="all",file=None,from_dir=self.folder,years="2021",threads=1)
        with patch.object(kb,"fetch_file",side_effect=AssertionError):
            out=kb.refresh(args)
        self.assertTrue(out["ok"],out)
        self.assertEqual(len(out["completed"]),8)
        kb.setup()
        res=kb.check()
        self.assertTrue(res["all_probes_found"] and res["risk_ready"])


def bdu_fixture(folder,size=2,shared=True,old=False,duplicate=False,formula=False,dtd=False,epoch=False):
    from xml.sax.saxutils import escape
    path=folder/"vullist.xlsx"
    strings=[]
    def row(i,cols):
        data=[]
        for c,value in zip("ABCDEFHIJKL",cols):
            if value is None:
                continue
            ref=c+str(i)
            if c=="C" and i>2 and formula:
                data.append(f'<c r="{ref}"><f>1+1</f><v>2</v></c>')
            elif isinstance(value,int):
                data.append(f'<c r="{ref}"><v>{value}</v></c>')
            elif shared:
                data.append(f'<c r="{ref}" t="s"><v>{len(strings)}</v></c>')
                strings.append("<si><r><t>"+escape(value)+"</t></r></si>")
            else:
                data.append(f'<c r="{ref}" t="inlineStr"><is><t>{escape(value)}</t></is></c>')
        return '<row r="%d">%s</row>'%(i,"".join(data))
    rows=[row(1,["Перечень БДУ"]),row(2,["Идентификатор","Название ПО",
        " Идентификаторы других систем\nописаний уязвимости ","Версия ПО","Наименование уязвимости",
        "Вендор ПО","Дата последнего обновления","Возможные меры по устранению",
        "Компенсирующие меры","CVSS 3.0","Информация об устранении"])]
    for n in range(size):
        key="BDU:2026-%05d"%(1 if duplicate else n+1)
        ids="CVE-2021-44228, CVE-2021-44228, cve-2020-1234" if n!=1 else None
        rows.append(row(n+3,[key,"Пример & Co",ids,"1.0","Текст CVE-2020-9999","Vendor",
              45000 if old else 46000,"Обновить ПО","Ограничить доступ","VECTOR","Выпущен патч"]))
    with zipfile.ZipFile(path,"w",zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/workbook.xml",'<workbook><workbookPr date1904="%s"/></workbook>'%int(epoch))
        if shared:
            z.writestr("xl/sharedStrings.xml",'<sst>'+"".join(strings)+"</sst>")
        z.writestr("xl/worksheets/sheet1.xml","<worksheet><sheetData/></worksheet>")
        z.writestr("xl/worksheets/sheet2.xml",('<!DOCTYPE foo>' if dtd else '')+
           '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'+
           "".join(rows)+"</sheetData></worksheet>")
    return path

class BDUTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.kb,_=prepare(tmp.name)
        self.kb.MIN_ROWS["bdu"]=1
        self.key=self.kb.DIAGNOSTIC_CVE
        self.bid="BDU:2026-00001"
        self.file=bdu_fixture(self.root)
        self.target=self.kb.catalog_path("bdu")
        quiet=patch.object(self.kb,"log")
        quiet.start()
        self.addCleanup(quiet.stop)

    def load(self,**kwargs):
        if kwargs:
            bdu_fixture(self.root,**kwargs)
        return self.kb.refresh_one("bdu",self.root)

    def two_sheets(self,mode="group"):
        # Deliberately reverse the part numbers. Never identify a worksheet by order.
        def row(n,items):
            return f'<row r="{n}">'+''.join(f'<c r="{col}{n}" t="inlineStr"><is><t>{value}</t></is></c>'
                                             for col,value in items.items())+'</row>'
        def sheet(rows):
            return "<worksheet><sheetData>"+"".join(rows)+"</sheetData></worksheet>"
        headers=dict(A="Идентификатор",B="Наименование уязвимости",E="Название ПО",
                     F="Версия ПО",T="Идентификаторы других систем описаний уязвимости")
        record=dict(A=self.bid,B="Первичная",E="Библиотека",F="2",T=self.key)
        other=dict(record,T="CVE-2030-0001")
        if mode=="orphan":
            other["A"]="BDU:2026-56789"
        details=[row(3,headers),row(4,other),row(5,dict(other,F="3"))]
        group=dict(A="Общая информация")
        if mode in ("group","orphan"):
            group["AE"]="Возможные меры по устранению с помощью результатов тестирования обновлений ПО"
        headers.update(AE="Идентификатор",AF="Наименование")
        record.update(AE="TO123",AF="Обновление")
        if mode=="reversed":
            record.update(A="TO123",AE=self.bid)
        if mode=="ambiguous":
            record["AE"]="BDU:2026-34567"
        primary=[row(2,group),row(3,headers),row(4,record)]
        path=self.file
        with zipfile.ZipFile(path,"w",zipfile.ZIP_DEFLATED) as z:
            z.writestr("xl/workbook.xml",'<workbook xmlns:r="urn:r"><sheets><sheet name="Уязвимости" r:id="u"/><sheet name="Компоненты" r:id="c"/></sheets></workbook>')
            z.writestr("xl/_rels/workbook.xml.rels",'<Relationships><Relationship Id="c" Target="/xl/worksheets/sheet1.xml"/><Relationship Id="u" Target="worksheets/sheet2.xml"/></Relationships>')
            z.writestr("xl/worksheets/sheet1.xml",sheet(details))
            z.writestr("xl/worksheets/sheet2.xml",sheet(primary))

    def test_update_ids_and_components(self):
        self.two_sheets()
        meta=self.load()
        self.assertEqual((meta["total"],meta["links"],meta["component_rows"],meta["component_parents"]),(1,1,2,1))
        row=self.kb.bdu_lookup(self.bid)["record"]
        self.assertEqual(row["tested_update_ids"],"TO123")
        self.assertEqual(row["tested_update_names"],"Обновление")
        self.assertEqual([i["versions"] for i in row["component_sample"]],["2","3"])
        self.assertEqual(self.kb.bdu_lookup("CVE-2030-0001")["state"],"not_found")
        self.assertEqual(self.kb.bdu_lookup(self.key)["total"],1)

    def test_reordered_id_candidates(self):
        self.two_sheets("reversed")
        self.load()
        self.assertEqual(self.kb.bdu_lookup(self.bid)["record"]["id"],self.bid)

    def test_ambiguous_ids_and_missing_parents(self):
        self.load()
        prev=self.target.read_bytes()
        for case in ("ambiguous","orphan"):
            self.two_sheets(case)
            with self.assertRaises(ValueError):
                self.load()
            self.assertEqual(prev,self.target.read_bytes())

    def test_shared_and_reverse_links(self):
        kb=self.kb
        meta=self.load()
        self.assertEqual((meta["total"],meta["linked_records"],meta["links"],meta["unique_cves"]),(2,1,2,2))
        rec=kb.bdu_lookup("бду:2026-00001")["record"]
        self.assertEqual(rec["cve"],["CVE-2020-1234",self.key])
        self.assertEqual(rec["measures"],"Обновить ПО")
        self.assertEqual(rec["compensating"],"Ограничить доступ")
        self.assertEqual(rec["product"],"Пример & Co")
        self.assertEqual(rec["modified"],"2025-12-09")
        self.assertEqual(kb.bdu_lookup(self.key)["matches"][0]["id"],self.bid)
        self.assertEqual(kb.bdu_lookup("CVE-2020-9999")["state"],"not_found")
        self.assertEqual(kb.bdu_lookup("BDU-2026-00002")["record"]["cve"],[])

    def test_inline_and_epoch(self):
        self.load(shared=False,epoch=True)
        self.assertEqual(self.kb.bdu_lookup(self.bid)["record"]["modified"],"2029-12-10")

    def test_pages(self):
        self.load(size=9)
        first=self.kb.risk_lookup(self.key)["bdu"]
        self.assertEqual((first["total"],first["next_offset"]),(8,5))
        last=self.kb.tool("bdu_lookup",{"id":self.key,"offset":5})
        self.assertEqual(len(last["matches"]),3)
        self.assertIsNone(last["next_offset"])
        self.assertFalse({h['id'] for h in first['matches']} & {h['id'] for h in last['matches']})

    def test_rollback_bad_input(self):
        self.load()
        raw=self.target.read_bytes()
        for arg in ("old","duplicate","formula","dtd"):
            with self.subTest(arg=arg),self.assertRaises((ValueError,sqlite3.Error)):
                self.load(**{arg:True})
            self.assertEqual(raw,self.target.read_bytes())
        self.file.write_bytes(b"<html>not a spreadsheet</html>")
        with self.assertRaises(zipfile.BadZipFile):
            self.load()
        self.assertEqual(raw,self.target.read_bytes())

    def test_backup_skip(self):
        self.load()
        self.assertTrue(self.load()["unchanged"])
        prev=self.target.read_bytes()
        self.load(size=4)
        self.assertEqual(self.target.with_suffix(".previous.sqlite").read_bytes(),prev)
        self.assertEqual(self.kb.catalog_status()["bdu"]["total"],4)

    def test_mcp_bdu_check_without_network(self):
        kb=self.kb
        with patch.object(kb,"fetch_file",side_effect=AssertionError("network")),patch("socket.socket.connect",side_effect=AssertionError("network")):
            self.assertEqual(kb.bdu_lookup(self.key)["state"],"not_loaded")
            self.load()
            kb.setup()
            res=kb.check()
            self.assertTrue(res["bdu_ready"])
            self.assertEqual(res["bdu_probe"],"found")
            self.assertEqual(kb.tool("risk_lookup",{"id":self.key})["bdu"]["total"],1)
            self.assertEqual(kb.tool("bdu_lookup",{"id":"BDU:2030-12345"})["state"],"not_found")

    def test_explicit_local_bdu(self):
        kb=self.kb
        alt=self.file.rename(self.root/"Выгрузка (1).xlsx")
        args=argparse.Namespace(only="bdu",file=None,from_dir=None,years=None,bdu_file=alt)
        with patch.object(kb,"fetch_file",side_effect=AssertionError):
            res=kb.refresh(args)
        self.assertTrue(res["ok"])
        self.assertEqual(kb.catalog_lookup("cve",self.key)["state"],"not_loaded")
        self.assertEqual(kb.bdu_lookup(self.key)["state"],"found")
        args.only="epss"
        with self.assertRaises(ValueError):
            kb.refresh(args)

    def test_bdu_bad_queries(self):
        for k,offset in [("not-id",0),(None,0),(self.key,-1),(self.bid,1),(self.key,True),("../bdu",0)]:
            with self.assertRaises(ValueError):
                self.kb.bdu_lookup(k,offset)

    def test_download_adapter_and_failure(self):
        kb=self.kb
        def fetch(url,path,limit):
            self.assertEqual(url,kb.BDU_URL)
            shutil.copyfile(self.file,path)
        with patch.object(kb,"fetch_file",side_effect=fetch):
            self.assertEqual(kb.refresh_one("bdu")["source"],kb.BDU_URL)
        old=self.target.read_bytes()
        with patch.object(kb,"fetch_file",side_effect=OSError("TLS")):
            with self.assertRaisesRegex(ValueError,"from-dir"):
                kb.refresh_one("bdu")
        self.assertEqual(old,self.target.read_bytes())
        self.target.write_bytes(b"broken")
        self.assertEqual(kb.risk_lookup(self.key)["bdu"]["state"],"error")


class CompactTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.kb,_=prepare(tmp.name)
        self.folder=Path(tmp.name)
        self.guard=patch("socket.socket.connect",side_effect=AssertionError("network"))
        self.guard.start()
        self.addCleanup(self.guard.stop)

    def request(self,tool,**args):
        result=self.kb.dispatch(dict(id=7,jsonrpc="2.0",method="tools/call",params=dict(name=tool,arguments=args)))
        self.assertFalse(result["result"]["isError"],result)
        return json.loads(result["result"]["content"][0]["text"])

    def test_status_views(self):
        short=self.request("kb_status")
        full=self.request("kb_status",detail="full")
        self.assertEqual(full,self.kb.tool("kb_status",{}))
        self.assertFalse("sha256" in short or "source" in short)
        self.assertEqual(short["active"],full["active"])
        self.assertEqual(len(self.kb.SCHEMAS),28)
        self.assertTrue(all("detail" in d["properties"] for d in self.kb.SCHEMAS.values()))

    def test_unique_and_replacement(self):
        r=self.request("attack_batch",ids=["t1070.001","T1033"," T1033 ","T9999.999"])
        self.assertEqual((r["requested"],r["unique"],r["duplicates_removed"]),(4,3,1))
        self.assertEqual(r["remaining_ids"],[])
        a,b,c=r["items"]
        self.assertEqual(a["replaced_by"]["id"],"T1685.005")
        self.assertEqual(a["replaced_by"]["state"],"active")
        self.assertEqual(b["record"]["state"],"active")
        self.assertEqual(c["record"]["state"],"not_found")
        self.assertEqual(self.request("attack_lookup",id=a["id"])["replaced_by"],a["replaced_by"])

    def test_bad_arguments(self):
        for name,params in [("attack_batch",dict(ids=[])),("attack_batch",dict(ids=["T1033"]*13)),
                ("risk_batch",dict(ids=["CVE-2021-44228"]*7)),("attack_batch",dict(ids=["T1033",True])),
                ("attack_batch",dict(ids=["CVE-2021-44228"])),("risk_batch",dict(ids=["T1033"])),
                ("attack_batch",dict(ids="T1033")),("kb_status",dict(detail=True)),
                ("risk_lookup",dict(id="CVE-2021-44228",url="x")),("kb_status",dict(detail="verbose"))]:
            with self.assertRaises(ValueError):
                self.kb.render_result(name,params)

    def test_search_short(self):
        s=self.request("attack_search",query="whoami.exe")
        self.assertEqual(set(s["candidates"][0]),{"name","id","state"})
        self.assertEqual(s["candidates"][0]["id"],"T1033")
        self.assertIn("url",self.request("attack_search",query="whoami.exe",detail="full")["candidates"][0])

    def test_preserve_bdu(self):
        kb=self.kb
        kb.MIN_ROWS["bdu"]=1
        bdu_fixture(self.folder)
        kb.refresh_one("bdu",self.folder)
        row=self.request("bdu_lookup",id="BDU:2026-00001")
        full=self.request("bdu_lookup",id="BDU:2026-00001",detail="full")
        for field in ("cve","measures","compensating","versions","product"):
            self.assertEqual(row["record"].get(field),full["record"].get(field))
        self.assertEqual(row["truncated_fields"],full["truncated_fields"])
        self.assertEqual(self.request("risk_lookup",id="CVE-2021-44228")["bdu"]["total"],1)

    def test_risk_dedup_and_missing(self):
        kb=self.kb
        fixture_catalogs(self.folder)
        kb.MIN_ROWS["cve"]=1
        kb.refresh_one("cve",self.folder)
        with patch.object(kb,"risk_lookup",wraps=kb.risk_lookup) as fn:
            r=self.request("risk_batch",ids=["CVE-2021-55555","cve-2021-55555","CVE-2021-9999"])
            self.assertEqual(fn.call_count,2)
        a,b=r["items"]
        self.assertIn("warning",a)
        self.assertEqual(a["cve"]["status"],"REJECTED")
        self.assertEqual(b["cve"]["state"],"not_found")
        self.assertEqual(b["nvd"]["state"],"not_loaded")
        self.assertEqual(r["remaining_ids"],[])

    def test_partial_failure(self):
        self.kb.catalog_path("kev").write_bytes(b"corrupt")
        row=self.request("risk_batch",ids=["CVE-2021-44228"])["items"][0]
        self.assertEqual(row["kev"]["state"],"error")
        self.assertEqual(row["bdu"]["state"],"not_loaded")

    def test_response_budget(self):
        kb=self.kb
        ids=["T1033","T1059.001","T1098.007","T1560.001"]
        seen=[]
        with patch.object(kb,"MAX_RESPONSE",520):
            todo=ids
            while todo:
                data=kb.render_result("attack_batch",{"ids":todo})
                self.assertLessEqual(len(data),520)
                r=json.loads(data)
                self.assertTrue(r["items"])
                seen.extend(t["record"]["id"] for t in r["items"])
                self.assertLess(len(r["remaining_ids"]),len(todo))
                todo=r["remaining_ids"]
            self.assertEqual(seen,ids)
        with patch.object(kb,"MAX_RESPONSE",64):
            with self.assertRaises(ValueError):
                kb.render_result("kb_status",{"detail":"full"})

    def test_cache_invalidation(self):
        kb=self.kb
        c=kb.ReplyCache()
        request=lambda: c.answer("attack_lookup",{"id":"T1033"})
        with patch.object(kb,"render_result",wraps=kb.render_result) as fn:
            self.assertEqual(request(),request())
            self.assertEqual(fn.call_count,1)
            c.answer("attack_lookup",{"id":"T1033","detail":"full"})
            self.assertEqual(fn.call_count,2)
            f=self.folder/"updated.json"
            f.write_bytes(fixture("20.3"))
            kb.update(f)
            self.assertEqual(json.loads(request())["release"],"20.3")
            self.assertEqual(fn.call_count,3)
            with patch.object(kb.time,"monotonic",return_value=kb.time.monotonic()+40):
                request()
            self.assertEqual(fn.call_count,4)

    def test_audit_bdu_logical_damage(self):
        kb=self.kb
        kb.MIN_ROWS["bdu"]=1
        bdu_fixture(self.folder)
        kb.refresh_one("bdu",self.folder)
        p=kb.catalog_path("bdu")
        self.assertEqual(kb.audit_one(p,"bdu",True)["total"],2)
        with sqlite3.connect(p) as con:
            con.execute("UPDATE bdu_map SET cve='CVE-2020-9888' WHERE cve='CVE-2020-1234'")
        con.close()
        self.assertEqual(kb.audit_one(p,"bdu")["links"],2)
        with self.assertRaisesRegex(ValueError,"Неверная связь"):
            kb.audit_one(p,"bdu",True)

    def test_nvd_missing_and_year(self):
        kb=self.kb
        fixture_catalogs(self.folder)
        kb.refresh_one("nvd",self.folder,2021)
        p=kb.catalog_path("nvd",2021)
        self.assertEqual(kb.audit_one(p,"nvd",True,2021)["total"],651)
        p.rename(kb.catalog_path("nvd",2020))
        result=kb.audit(True,"2021")
        self.assertFalse(result["ok"])
        for label in ("nvd-2021","nvd-2020","bdu"):
            self.assertIn(label,result["errors"])
        self.assertEqual(kb.catalog_status()["nvd"]["unreadable"],["nvd-2020"])

    def test_audit_attack_and_payload(self):
        kb=self.kb
        self.assertEqual(kb.audit_one(kb.DB,"attack",True)["active"],406)
        with sqlite3.connect(kb.DB) as con:
            con.execute("UPDATE catalog SET payload='{}' WHERE id='T1033'")
        con.close()
        self.assertIn("enterprise",kb.audit(True)["errors"])

    def test_cli_short_and_batch(self):
        def cli(*args):
            out=subprocess.run([sys.executable,"-I","-B","-X","utf8",self.kb.__file__,*args],
                   check=True,stdout=subprocess.PIPE,encoding="utf-8",errors="replace")
            return json.loads(out.stdout)
        self.assertNotIn("sha256",cli("status","--compact"))
        self.assertIn("sha256",cli("status"))
        self.assertEqual(cli("attack-batch","T1033","T1033")["duplicates_removed"],1)
        self.assertEqual(cli("risk-batch","CVE-2021-44228")["items"][0]["nvd"]["state"],"not_loaded")

    def test_risk_remaining_and_large_card(self):
        kb=self.kb
        ids=["CVE-2021-1111","CVE-2021-2222","CVE-2021-3333"]
        def fake(k):
            return dict(id=k,notice="fixture",value="x"*(15000 if k==ids[1] else 7000))
        with patch.object(kb,"risk_lookup",side_effect=fake):
            first=self.request("risk_batch",ids=ids,detail="full")
            self.assertEqual(first["remaining_ids"],ids[1:])
            last=self.request("risk_batch",ids=first["remaining_ids"],detail="full")
            self.assertEqual(last["items"][0]["state"],"error")
            self.assertEqual(last["items"][1]["id"],ids[-1])
            self.assertEqual(last["remaining_ids"],[])
            self.assertLessEqual(len(kb.packed(last)),kb.MAX_RESPONSE)

    def test_status_fresh_after_error(self):
        kb=self.kb
        cache=kb.ReplyCache()
        with patch.object(kb,"render_result",wraps=kb.render_result) as fn:
            for _ in range(2):
                cache.answer("kb_status",{})
            self.assertEqual(fn.call_count,2)
        kb.catalog_path("epss").write_bytes(b"corrupt")
        cache.answer("risk_lookup",{"id":"CVE-2021-44228"})
        self.assertFalse(cache.data)

    def test_audit_all_and_stale(self):
        kb=self.kb
        case=RiskTests("test_update_all_local")
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.test_update_all_local()
        kb=case.kb
        self.assertTrue(kb.audit(True,"2021")["ok"])
        p=kb.catalog_path("vulnrichment")
        m=kb.previous_meta(p)
        m["sha256"]="a"*64
        with sqlite3.connect(p) as con:
            con.execute("UPDATE metadata SET payload=?",(kb.dump(m),))
        con.close()
        self.assertIn("vulnrichment",kb.audit()["errors"])
        self.assertEqual(json.loads(kb.render_result("risk_batch",{"ids":[case.key]}))["items"][0]["vulnrichment"]["state"],"stale")


def blue_fixtures(kb,folder,extra=False):
    def put(kind,obj):
        (folder/kb.BLUE_FEEDS[kind][1]).write_text(json.dumps(obj),encoding="utf8")
    graph=[{"d3f:d3fend-id":[{"@value":"D3-PSA"}],"rdfs:label":{"@value":"Process Spawn Analysis"},
            "d3f:definition":"sample definition"}]
    graph.extend({"https://example.invalid#technique-id":"D3-TEST"+str(i),"rdfs:label":"Sample"+str(i)} for i in range(36))
    put("d3fend",{"@graph":graph,"@context":"https://example.invalid"})
    with kb.zipfile.ZipFile(folder/"sigma-master.zip","w") as z:
        for i in range(110):
            z.writestr(f"sigma-master/rules/windows/sub/{i}.yml",
                f"title: 'Synthetic event {i}'\nid: {kb.uuid.UUID(int=i+1)}\nstatus: test\n"
                "tags:\n    - attack.t1033\nlogsource:\n    product: windows\n    service: security\n"
                "detection:\n    selection: NEVER_IMPORT_THIS\n")
        z.writestr("sigma-master/rules/windows/bad.yml","title: short\n")
        z.writestr("sigma-master/rules_archived/bad.yml","forbidden")
    for kind in ("gtfobins","lolbas"):
        def node(i):
            name=f"Tool{i}"
            return dict(type="blob",mode="100644",path="_gtfobins/"+name if kind=="gtfobins" else "yml/OSBinaries/"+name+".exe.yml",content="NEVER_IMPORT_THIS")
        put(kind,dict(truncated=False,tree=[node(i) for i in range(40+int(extra))]+[
            dict(type="blob",mode="120000",path="_gtfobins/link"),dict(type="blob",mode="100644",path="foreign/unsafe")]))


class BlueTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.kb,_=prepare(temp.name)
        self.folder=Path(temp.name)
        self.args=argparse.Namespace(only="blue",file=None,from_dir=self.folder,years=None)
        blue_fixtures(self.kb,self.folder)
    def test_ad01_stdio(self):
        ids=["Security:"+str(k) for k in [4688,4771,4768,4624,5140,4769,1102]]+["Sysmon:1","Sysmon:3"]
        codes=["KRB:0x18","KRB:0x0","ETYPE:0x17","LOGON:2","LOGON:3"]
        req=[("event_batch",ids),("code_batch",codes),("code_batch",["0x17"]),("event_batch",["Security:1"])]
        wire="".join(json.dumps(dict(jsonrpc="2.0",id=i,method="tools/call",params=dict(name=n,arguments=dict(ids=vals))))+"\n" for i,(n,vals) in enumerate(req))
        out=subprocess.run([sys.executable,"-I","-B",self.kb.__file__,"serve"],input=wire,text=True,encoding="utf8",capture_output=True,timeout=30,check=True)
        data=[json.loads(line)["result"] for line in out.stdout.splitlines()]
        self.assertEqual(len(data),4)
        for r,count in zip(data,[9,5]):
            rows=json.loads(r["content"][0]["text"])["items"]
            self.assertEqual(len(rows),count)
            self.assertTrue(all(it["state"]=="found" for it in rows))
        self.assertTrue(data[2]["isError"])
        self.assertEqual(json.loads(data[3]["content"][0]["text"])["items"][0]["state"],"not_found")
    def test_distinct_code_tables(self):
        ids=["KRB:0x17","ETYPE:0x17","etype:23","KRB:0x18","ETYPE:0x18","ETYPE:17","NTSTATUS:0xc000006a"]
        result=self.kb.tool("code_batch",dict(ids=ids))
        self.assertEqual(result["duplicates_removed"],1)
        rows=result["items"]
        for v,key in zip(rows,["KDC_ERR_KEY_EXPIRED","RC4-HMAC","KDC_ERR_PREAUTH_FAILED","RC4-HMAC-EXP","AES128","STATUS_WRONG_PASSWORD"]):
            self.assertTrue(v["meaning"].startswith(key))
            self.assertTrue(v["source"].startswith("https://"))
    def test_bad_blue_inputs(self):
        cache=self.kb.ReplyCache()
        for vals in [[],["0x18"],"ETYPE:17",["LOGON:-1"],[None],["KRB:0x17"]*25,["ETYPE:17.0"],["KRB:4294967296"],["Security:4624"]]:
            with self.assertRaises(ValueError):
                cache.answer("code_batch",dict(ids=vals))
        for q in [dict(catalog="lolbas",query="../test"),dict(catalog="?",query="x"),dict(catalog="sigma",query="ok",limit=True),dict(catalog="sigma",query="ok",limit=9)]:
            with self.assertRaises(ValueError):
                cache.answer("defense_search",q)
    def test_starter_and_offline(self):
        kb=self.kb
        kb.setup()
        with patch.object(kb,"fetch_file",side_effect=AssertionError):
            self.assertEqual(kb.defense_search("sigma","Security Eventlog Cleared")["mode"],"starter")
            self.assertEqual(kb.defense_search("gtfobins","test")["state"],"not_loaded")
            self.assertEqual(kb.defense_search("d3fend","D3-PS")["state"],"not_found")
            result=kb.check()
            self.assertTrue(result["blue_ok"])
            self.assertFalse(result["blue"]["all_imported"])
            self.assertTrue(kb.refresh(self.args)["ok"])
            self.assertTrue(kb.check()["blue"]["all_imported"])
    def test_blue_indexes(self):
        kb=self.kb
        self.assertTrue(kb.refresh(self.args)["ok"])
        for name in kb.BLUE_FEEDS:
            self.assertNotIn(b"NEVER_IMPORT_THIS",kb.blue_path(name).read_bytes())
            self.assertTrue(kb.blue_refresh(name,self.folder)["unchanged"])
        sigma=kb.defense_search("sigma","T1033",2)
        self.assertTrue(sigma["more"])
        self.assertEqual(len(sigma["items"]),2)
        self.assertEqual(sigma["total"],110)
        self.assertEqual(kb.blue_status()["sigma"]["skipped"],1)
        self.assertEqual(sigma["items"][0]["logsource"],"windows/security")
        self.assertEqual(kb.defense_search("sigma","T1033.001")["state"],"not_found")
        self.assertEqual(kb.defense_search("d3fend","D3-PSA",full=True)["items"][0]["definition"],"sample definition")
        self.assertEqual(kb.defense_search("lolbas","Tool5.exe")["items"],[dict(id="tool5.exe",name="tool5.exe")])
        self.assertEqual(kb.defense_search("gtfobins","tool5")["state"],"not_found")
        self.assertEqual(kb.defense_search("gtfobins","Tool5")["state"],"found")
    def test_blue_backup_and_cache(self):
        kb=self.kb
        cache=kb.ReplyCache()
        args=dict(catalog="gtfobins",query="Tool40")
        def state():
            return json.loads(cache.answer("defense_search",args))["state"]
        self.assertEqual(state(),"not_loaded")
        kb.blue_refresh("gtfobins",self.folder)
        self.assertEqual(state(),"not_found")
        path=kb.blue_path("gtfobins")
        before=kb.hash_file(path)
        blue_fixtures(kb,self.folder,True)
        kb.blue_refresh("gtfobins",self.folder)
        self.assertEqual(state(),"found")
        self.assertEqual(before,kb.hash_file(path.with_suffix(".previous.sqlite")))
    def test_blue_bad_files_rollback(self):
        kb=self.kb
        self.assertTrue(kb.refresh(self.args)["ok"])
        before=kb.snapshot_stamp()
        for kind in kb.BLUE_FEEDS:
            (self.folder/kb.BLUE_FEEDS[kind][1]).write_bytes(b'{"tree":[],"truncated":true}')
        update=kb.refresh(self.args)
        self.assertEqual(set(update["errors"]),set(kb.BLUE_FEEDS))
        self.assertEqual(before,kb.snapshot_stamp())
        self.assertTrue(kb.blue_status()["all_imported"])
    def test_blue_deep_audit(self):
        kb=self.kb
        kb.blue_refresh("lolbas",self.folder)
        path=kb.blue_path("lolbas")
        with kb.contextlib.closing(kb.sqlite3.connect(path)) as db:
            db.execute("UPDATE catalog SET payload=? WHERE id='tool1.exe'",(json.dumps(dict(id="tool1.exe",name="tool1.exe",extra="oops")),))
            db.commit()
        with self.assertRaises(ValueError):
            kb.blue_audit(path,"lolbas",True)
        path.write_bytes(b"not a database")
        self.assertFalse(kb.blue_status()["ok"])
    def test_blue_network_adapter(self):
        kb=self.kb
        sources={url:(self.folder/file,size) for url,file,size,_ in kb.BLUE_FEEDS.values()}
        def fetch(url,path,size):
            self.assertEqual(size,sources[url][1])
            shutil.copyfile(sources[url][0],path)
        self.args.from_dir=None
        with patch.object(kb,"fetch_file",side_effect=fetch) as mock:
            self.assertTrue(kb.refresh(self.args)["ok"])
            self.assertEqual(mock.call_count,4)
        self.assertTrue(kb.blue_status()["all_imported"])


class IncidentTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.kb,_=prepare(tmp.name)
    def query(self,name,**args):
        return json.loads(self.kb.render_result(name,args))
    def test_roles(self):
        f=self.query("event_fields",ids=["security:4769"])["items"][0]["fields"]
        self.assertIn("инициатор",f["AccountName"])
        self.assertIn("целевая",f["ServiceName"])
    def test_cards(self):
        for key in self.kb.IR_EVENTS:
            full=self.query("event_fields",ids=[key],detail="full")["items"][0]
            self.assertIn("source",full)
            for name,keys in self.kb.IR_VIEWS.items():
                item=self.query(name,ids=[key])["items"][0]
                for k in keys:
                    self.assertTrue(item[k])
                    self.assertEqual(item[k],full[k])
    def test_unsupported(self):
        o=self.query("correlation_lookup",ids=["Security:1","Sysmon:1","SYSMON:1"])
        self.assertEqual(o["duplicates_removed"],1)
        self.assertEqual([r["state"] for r in o["items"]],["not_found","found"])
    def test_attack_guidance(self):
        a,b,c=self.query("attack_evidence",ids=["T1070.001","T1033","T9999.999"])["items"]
        self.assertIn("1102",a["criteria"])
        self.assertTrue(b["criteria"])
        self.assertNotIn("criteria",c)
    def test_review_mixed_claims(self):
        negative = "Порт 443 не доказывает HTTPS"
        positive = "RC4 подтверждает Kerberoasting"
        for joiner in (", но ", ", а ", ", однако ", " и ", ", ", "; ", ". "):
            for left, right in ((negative, positive), (positive, negative)):
                with self.subTest(left=left, joiner=joiner):
                    text = "Проверить время.\n" + left + joiner + right + "."
                    flags = self.query("incident_review", text=text)["flags"]
                    self.assertEqual([(f["rule"], f["lines"]) for f in flags], [("ticket", [2])])

    def test_review_negation_boundaries(self):
        for text, expected in [
            ("Порт 443 не доказывает HTTPS, но RC4 не подтверждает Kerberoasting.", []),
            ("Порт 443 доказывает HTTPS, но RC4 не подтверждает Kerberoasting.", ["port"]),
            ("RC4 не доказывает Kerberoasting, а 4769 подтверждает Kerberoasting.", ["ticket"]),
            ("5140 не подтверждает чтение, но 5145 доказывает копирование.", ["copy"]),
            ("Порт 443, по мнению автора, доказывает HTTPS.", ["port"]),
            ("RC4 и 4769 не подтверждают Kerberoasting.", []),
            ("Порт 443 открыт, но RC4 подтверждает Kerberoasting.", ["ticket"]),
            ("Порт 443 доказывает HTTPS, но RC4 подтверждает Kerberoasting.", ["ticket", "port"]),
        ]:
            with self.subTest(text=text):
                flags = self.query("incident_review", text=text)["flags"]
                self.assertEqual([f["rule"] for f in flags], expected)

    def test_review_no_echo(self):
        cache=self.kb.ReplyCache()
        out=cache.answer("incident_review",dict(text="DO_NOT_ECHO\nДля Kerberoasting нужна серия билетов."))
        self.assertEqual(json.loads(out)["flags"][0]["lines"],[2])
        self.assertNotIn("DO_NOT_ECHO",out)
        self.assertFalse(cache.data)
        self.assertFalse(self.query("incident_review",text="Проверить время и сеансы.")["flags"])
    def test_limits(self):
        for name,args in [("event_fields",dict(ids=["Sysmon:3"]*9)),("attack_evidence",dict(ids=["bad"])),
            ("evidence_lookup",dict(ids=["KRB:0"])),("incident_review",dict(text=" ")),
            ("incident_review",dict(text="x"*24001)),("incident_review",dict(path="test.txt"))]:
            with self.assertRaises(ValueError):
                self.query(name,**args)
    def test_numeric_alias(self):
        a,b=self.query("code_batch",ids=["ETYPE:0x17","ETYPE:23","ETYPE:17"])["items"]
        self.assertEqual(a["duplicates"],["ETYPE:23"])
        self.assertEqual(b["input"],"ETYPE:17")
        self.assertEqual(b["id"],"ETYPE:0x11")
    def test_series_unrelated(self):
        for line in ("Критерий T1110.001 требует устойчивой серии.", "Нужна серия проверок состояния.",
                     "Отчёт про Kerberoasting. Для подбора пароля нужна серия отказов.",
                     "Для Kerberoasting не нужна серия запросов."):
            self.assertFalse(self.kb.ir_review(line)["flags"])
    def test_series_context(self):
        s="Проверить часы.\nДля Kerberoasting нужна серия билетов.\nT1558.003 требует серии запросов."
        self.assertEqual(self.kb.ir_review(s)["flags"][0]["lines"],[2,3])
    def test_termination_card(self):
        row=self.query("correlation_lookup",ids=["Sysmon:5"])["items"][0]
        self.assertIn("ProcessGuid",row["correlation"])
        self.assertIn("PID",row["correlation"])
    def test_web_service_criteria(self):
        kb=self.kb
        def sample(name,args):
            return dict(id=args["id"],record=dict(id=args["id"],state="active"))
        with patch.object(kb,"single_tool",side_effect=sample):
            self.assertIn("веб-сервиса",self.query("attack_evidence",ids=["T1567"])["items"][0]["criteria"])
    def test_prefix_feedback(self):
        with self.assertRaisesRegex(ValueError,"ETYPE:0x12"):
            self.query("code_batch",ids=["18"])
    def test_incident_probe(self):
        self.kb.setup()
        self.assertTrue(self.kb.check()["incident_ok"])

class ExtensionTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.kb,self.source=prepare(t.name)
    def call(self,name,**kw):
        return json.loads(self.kb.render_result(name,kw))
    def test_ad01(self):
        log=(HERE/"examples"/"ad01"/"AD01-log.txt").read_text(encoding="utf-8-sig")
        r=self.call("incident_facts",text=log,checks=["8.LogonType=2","8.LogonType=3","12.Protocol=TCP","32.host=WS2"])
        self.assertEqual([c["state"] for c in r["checks"]],["mismatch","match","missing","unknown_record"])
        self.assertEqual((r["count"],r["span_s"]),(13,508))
        self.assertEqual(r["timeline"][11]["out"],dict(bytes=8589934592,GB="8.589934592",GiB="8",Mbps=None))
        self.assertTrue(any("81 с" in n["check"] for n in r["review"]))
    def test_competing_claims(self):
        x=self.kb.ir_review("Порт 443 не доказывает HTTPS.\nПорт 443 — только TCP.\nRC4 подтверждает Kerberoasting.")
        self.assertEqual([(f["rule"],f["lines"]) for f in x["flags"]],[("transport",[2]),("ticket",[3])])
    def test_typed_fields(self):
        r=self.call("incident_facts",text="00:01:03 DC Security EventID 4769\nStatus=0x17\nTicketEncryptionType=0x17")
        self.assertEqual(r["timeline"][0]["status"]["code"],"KRB:0x17")
        self.assertEqual(r["timeline"][0]["ticketencryptiontype"]["meaning"],"RC4-HMAC")
    def test_duration_and_sort(self):
        rows="10:00:02 F\nBytesOut=250000\nDurationSeconds=0.5\n10:00:00 H Sysmon EventID 1"
        r=self.call("incident_facts",text=rows)
        self.assertEqual(r["timeline"][0]["ref"],2)
        self.assertEqual(r["timeline"][1]["out"]["Mbps"],"4.000000")
    def test_bad_excerpt(self):
        for data in ["","bad", "25:00:00 H Sysmon EventID 1","10:00:00 F\nBytesOut=abc",
                     "10:00:00 F\nBytesOut=1\nBytesOut=1","10:00:00 F\nBytesOut=2\nDurationSeconds=0","10:00:00 F\nBytesOut=1\n"*33]:
            with self.assertRaises(ValueError):
                self.call("incident_facts",text=data)
    def test_same_host(self):
        log="12:00:00 A Security EventID 4624\nTargetLogonId=0x33\n12:00:01 B Security EventID 5140\nSubjectLogonId=0x33"
        self.assertFalse(self.call("incident_facts",text=log)["possible_links"])
        self.assertEqual(self.call("incident_facts",text=log.replace(" B "," A "))["possible_links"][0]["possible"],[1])
    def test_windows_templates(self):
        rows=[dict(id=1,version=0,provider=p,fields=["Image"],channel="Demo",description="Тест") for p in ("A","B")]
        p=self.root/"a.jsonl"
        p.write_text("\n".join(map(json.dumps,rows)),encoding="utf-8-sig")
        self.kb.local_build("windows",p)
        self.assertEqual(self.call("windows_lookup",event_id=1)["total"],2)
        self.assertEqual(self.call("windows_lookup",event_id=1,provider="a",version=0)["items"][0]["provider"],"A")
        p.write_text("{}",encoding="utf-8")
        with self.assertRaises(KeyError):
            self.kb.local_build("windows",p)
        self.assertEqual(self.call("windows_lookup",event_id=1)["total"],2)
    def test_local_docs(self):
        d=self.root/"private"
        d.mkdir()
        p=d/"Порядок.md"
        p.write_text("Правила\nСнимок памяти\nПроверка доступа",encoding="utf-8")
        self.kb.local_build("docs",d)
        x=self.call("docs_search",query="снимок памяти")
        self.assertEqual(x["items"][0]["lines"],[1,3])
        self.assertEqual(x["items"][0]["sha256"],self.kb.hash_file(p))
        self.assertEqual(self.call("docs_search",query="памяти zzz")["mode"],"OR")
        self.assertEqual(self.call("docs_search",query="нетсовпадений")["items"],[])
        p.write_bytes(b"\0")
        with self.assertRaises(ValueError):
            self.kb.local_build("docs",d)
        self.assertEqual(self.call("docs_search",query="Снимок")["state"],"found")
    def test_books_index(self):
        try:
            import pymupdf
        except ImportError:
            self.skipTest("Optional PyMuPDF not installed")
        d=self.root/"books"
        d.mkdir()
        p=d/"sample.pdf"
        with pymupdf.open() as doc:
            doc.set_metadata({"title":"Synthetic security reference"})
            page=doc.new_page()
            page.insert_text((60,60),"Audit logs preserve evidence.")
            doc.new_page()
            page=doc.new_page()
            page.insert_text((60,60),"Kerberos authentication reference.")
            doc.save(p)
        self.assertEqual(self.call("books_search",query="Kerberos")["state"],"not_loaded")
        info=self.kb.book_build(d)
        self.assertEqual((info["files"],info["pages"],info["pages_indexed"],info["pages_no_text"]),(1,3,2,1))
        found=self.call("books_search",query="Kerberos")
        self.assertEqual(found["items"][0]["page"],3)
        self.assertEqual(found["items"][0]["sha256"],self.kb.hash_file(p))
        self.assertEqual(self.call("books_search",query="Kerberos zzz")["mode"],"OR")
        self.assertEqual(self.call("books_search",query="zzzz")["state"],"not_found")
        self.assertEqual(self.kb.books_status()["total"],2)
        self.assertEqual(self.call("docs_search",query="Kerberos")["state"],"not_loaded")
        with self.assertRaises(ValueError):
            self.call("books_search",query="Kerberos",path="sample.pdf")
        p.unlink()
        with self.assertRaises(ValueError):
            self.kb.book_build(d)
        self.assertEqual(self.call("books_search",query="Kerberos")["state"],"found")

    def test_book_hybrid(self):
        kb=self.kb
        path=kb.local_path("books")
        path.parent.mkdir(parents=True,exist_ok=True)
        with kb.contextlib.closing(kb.sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE metadata(payload TEXT)")
            db.execute("INSERT INTO metadata VALUES (?)",(json.dumps({"updated_utc":"test","total":2}),))
            db.execute("CREATE VIRTUAL TABLE chunks USING fts5(title,file UNINDEXED,body,page UNINDEXED,fragment UNINDEXED,digest UNINDEXED)")
            db.executemany("INSERT INTO chunks VALUES (?,?,?,?,?,?)",[
                ("Reference","sample.pdf","Audit logs",1,1,"hash1"),
                ("Reference","sample.pdf","Authentication records",2,1,"hash1")])
        vectors=[[1.0]+[0.0]*767,[0.0,1.0]+[0.0]*766]
        with patch.object(kb,"book_embed_request",return_value=vectors) as mock:
            r=kb.books_embed("127.0.0.1",1234,False,10,2)
            self.assertEqual(r["total"],2)
            self.assertEqual(mock.call_args.args[-1],["Audit logs","Authentication records"])
        self.assertEqual(kb.books_vector_status()["state"],"ready")
        with patch.object(kb,"book_embed_request",return_value=[vectors[1]]):
            r=kb.books_hybrid("Authentication","127.0.0.1",1234,False,10)
            self.assertEqual(r["items"][0]["page"],2)
            self.assertEqual(r["items"][0]["cosine"],1)
            self.assertEqual(r["items"][0]["lexical_rank"],1)
            self.assertEqual(r["items"][0]["vector_rank"],1)
            r=kb.books_hybrid("unmatched","127.0.0.1",1234,False,10)
            self.assertEqual(r["items"][0]["page"],2)
            self.assertIsNone(r["lexical_mode"])
        with patch.object(kb,"book_embed_request",side_effect=ValueError("server failed")):
            with self.assertRaises(ValueError):
                kb.books_embed("127.0.0.1",1234,False,10,2)
        self.assertEqual(kb.books_vector_status()["state"],"ready")
        with kb.contextlib.closing(kb.sqlite3.connect(path)) as db, db:
            db.execute("UPDATE chunks SET body='Replacement' WHERE rowid=1")
        self.assertEqual(kb.books_vector_status()["state"],"stale")
        with patch.object(kb,"book_embed_request") as mock:
            self.assertEqual(kb.books_hybrid("Authentication","127.0.0.1",1234,False,10)["state"],"stale")
            mock.assert_not_called()

    def test_book_embedding_api(self):
        kb=self.kb
        v=[2.0]+[0.0]*767
        response=json.dumps({"data":[{"index":1,"embedding":v},{"index":0,"embedding":v}]}).encode()
        with patch.object(kb.http.client,"HTTPConnection") as connect:
            conn=connect.return_value
            conn.getresponse.return_value.status=200
            conn.getresponse.return_value.read.return_value=response
            with patch.dict(kb.os.environ,{"LM_API_TOKEN":"test-token"}):
                out=kb.book_embed_request("192.168.88.216",1235,False,20,["one","two"])
                args=conn.request.call_args.args
                self.assertEqual(args[:2],("POST","/v1/embeddings"))
                self.assertEqual(json.loads(args[2])["input"],["search_document: one","search_document: two"])
                self.assertNotIn("Authorization",args[3])
                kb.book_embed_request("192.168.88.216",1235,True,20,["one","two"],query=True)
                args=conn.request.call_args.args
                self.assertEqual(json.loads(args[2])["input"],["search_query: one","search_query: two"])
                self.assertEqual(args[3]["Authorization"],"Bearer test-token")
            self.assertEqual(out[0][0],1.0)
            with self.assertRaises(ValueError):
                kb.book_embed_request("8.8.8.8",1235,True,20,["test"])
            with self.assertRaises(ValueError):
                kb.book_unit([0.0]*768)
            with self.assertRaises(ValueError):
                kb.book_unit([float("nan")]*768)

    def test_book_chunks(self):
        chunks=list(self.kb.book_chunks("Audit "*700))
        self.assertGreater(len(chunks),1)
        self.assertTrue(all(0<len(c)<=1100 for c in chunks))
        self.assertEqual(list(self.kb.book_chunks("  ")),[])

    def test_no_files_from_mcp(self):
        for name,args in [("docs_search",{"query":"file","path":"X"}),("linux_lookup",{"ids":[1]}),
                          ("risk_review",{"ids":["bad"]}),("windows_lookup",{"event_id":True}),
                          ("detection_lookup",{"id":"T1033","offset":-1})]:
            with self.assertRaises(ValueError):
                self.call(name,**args)
    def test_detection_stix(self):
        kb=self.kb
        bundle=json.loads(fixture())
        def obj(typ,key,**kw):
            return dict(type="x-mitre-"+typ,id=key,name=key,external_references=[dict(source_name="mitre-attack",external_id=key)],**kw)
        bundle["objects"].extend([obj("data-component","DC0001"),
            obj("analytic","AN0001",x_mitre_log_source_references=[dict(name="sysmon",channel="1",x_mitre_data_component_ref="DC0001")]),
            obj("detection-strategy","DET0001",x_mitre_analytic_refs=["AN0001"]),
            dict(type="relationship",source_ref="DET0001",target_ref="attack-pattern--T1033",relationship_type="detects")])
        self.source.write_text(json.dumps(bundle),encoding="utf-8")
        kb.update(self.source)
        r=self.call("detection_lookup",id="T1033")
        self.assertEqual(r["items"][0]["logs"][0]["component"],"DC0001")
        self.assertEqual(self.call("detection_lookup",id="T1070.001")["state"],"revoked")
        self.source.write_bytes(fixture())
        with self.assertRaises(ValueError): kb.update(self.source)
        self.assertEqual(self.call("detection_lookup",id="T1033")["total"],1)
    def test_sigma_meta(self):
        kb=self.kb
        blue_fixtures(kb,self.root)
        with kb.zipfile.ZipFile(self.root/"sigma-master.zip","a") as z:
            z.writestr("repo/rules/test.yml","title: XYZ\nid: "+str(kb.uuid.uuid4())+
                       "\ndetection:\n    s:\n        EventID: 1102\nfalsepositives:\n  - Foo\nlevel: high\nfields:\n  - User\n")
        kb.blue_refresh("sigma",self.root)
        x=self.call("defense_search",catalog="sigma",query="EventID:1102",detail="full")["items"][0]
        self.assertEqual((x["falsepositives"],x["level"],x["fields"]),(["Foo"],"high",["User"]))
    def test_risk_queue(self):
        kb=self.kb
        def card(key):
            r={k:dict(state="not_loaded") for k in ("cve","bdu","nvd",*kb.RISK)}
            r["cve"]=dict(state="found",status="REJECTED" if key.endswith("1") else "PUBLISHED")
            r["kev"]=dict(state="found")
            return r
        with patch.object(kb,"risk_lookup",side_effect=card):
            got=self.call("risk_review",ids=["CVE-2021-1111","CVE-2021-1112","cve-2021-1111"])
            self.assertEqual([i["queue"] for i in got["items"]],["review_kev","verify_rejection"])
    def test_linux_and_missing(self):
        x=self.call("linux_lookup",ids=["audit:SYSCALL","JOURNAL:_PID","UNKNOWN"])
        self.assertEqual([i["state"] for i in x["items"]],["found","found","not_found"])
    def test_bench_scoring(self):
        bench=load_module(HERE/"bench.py")
        reply=dict(output=[dict(type="reasoning",content="PRIVATE"),dict(type="tool_call",tool="linux_lookup"),
                           dict(type="message",content="PAIR=AC\nREAD=UNKNOWN")])
        x=bench.evaluate("linux",reply)
        self.assertTrue(x["passed"])
        self.assertNotIn("PRIVATE",str(x))
        reply["output"].append(dict(type="message",content="READ=YES"))
        self.assertFalse(bench.evaluate("linux",reply)["passed"])
        reply["output"].pop()
        reply["output"][1]["tool"]="kb_status"
        self.assertFalse(bench.evaluate("linux",reply)["passed"])
    def test_bench_local_api(self):
        import threading
        from http.server import BaseHTTPRequestHandler,HTTPServer
        bench=load_module(HERE/"bench.py")
        received=[]
        class Fake(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                received.append((self.path,body))
                msg=dict(output=[dict(type="tool_call",tool="linux_lookup"),
                                 dict(type="message",content="PAIR=AC\nREAD=UNKNOWN")],
                         stats=dict(input_tokens=1500))
                self.send_response(200)
                if body.get("stream"):
                    self.send_header("Content-Type","text/event-stream")
                    self.end_headers()
                    for event in (dict(type="tool_call.start",tool="linux_lookup"),dict(type="chat.end",result=msg)):
                        self.wfile.write(("data: "+json.dumps(event)+"\n\n").encode())
                else:
                    self.end_headers()
                    self.wfile.write(json.dumps(msg).encode())
        with HTTPServer(("127.0.0.1",0),Fake) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            try:
                cmd=[sys.executable,"-I","-B",str(HERE/"bench.py"),"--case","linux","--out",str(self.root),
                     "--model","mock","--repeat","2","--port",str(server.server_port)]
                subprocess.run(cmd,capture_output=True,check=True,timeout=30)
            finally:
                server.shutdown()
                worker.join(5)
        self.assertEqual(len(received),2)
        self.assertEqual(received[0][0],"/api/v1/chat")
        self.assertFalse(received[0][1]["store"])
        self.assertEqual(received[0][1]["integrations"],["mcp/cybersec-kb"])
        self.assertTrue(next(self.root.glob("KB-*/report.html")).stat().st_size>500)
        self.assertIn("1500",next(self.root.glob("KB-*/runs.csv")).read_text(encoding="utf-8-sig"))


class ConsoleTests(unittest.TestCase):
    def test_format_diagnostics(self):
        b=load_module(HERE/"bench.py")
        def check(text):
            return b.evaluate("clock",dict(output=[dict(type="tool_call",tool="incident_facts"),
                                                   dict(type="message",content=text)]))
        good="SPAN=95\nGIB=8\nMBPS=UNKNOWN\nPROTOCOL=UNKNOWN"
        self.assertTrue(check(good)["passed"])
        for prefix,reason in [("```","fence"),("PRIVATE=VALUE","unknown_key"),("private text","invalid_line")]:
            r=check(prefix+"\n"+good)
            self.assertEqual(r["format_detail"],"1:"+reason)
            self.assertFalse(r["passed"])
            self.assertEqual(r["correct"],4)
        self.assertIn("duplicate_SPAN",check(good+"\nSPAN=95")["format_detail"])
        self.assertIn("missing_SPAN",check("GIB=8")["format_detail"])

    def test_prompt_template(self):
        b=load_module(HERE/"bench.py")
        for case,(_,_,answers) in b.CASES.items():
            original=b.payload("test",case,"default","")
            enhanced=b.payload("test",case,"default","",True)
            self.assertTrue(enhanced["input"].startswith(original["input"]))
            self.assertEqual(enhanced["input"].splitlines()[-len(answers):],[k+"=<VALUE>" for k in answers])
            self.assertEqual(enhanced["integrations"],original["integrations"])

    def test_short_deadline(self):
        import threading
        b=load_module(HERE/"bench.py")
        args=b.argparse.Namespace(port=1,host="127.0.0.1",timeout=3600,send_token=False,case_timeout=0.15)
        stop=threading.Event()
        def block(*a,notify):
            stop.wait(2)
        try:
            with patch.object(b,"request",side_effect=block),self.assertRaisesRegex(RuntimeError,"CASE_TIMEOUT"):
                b.short_request(args,{})
        finally:
            stop.set()

    def test_compact16(self):
        b=load_module(HERE/"bench.py")
        prompt=b.system_text(b.argparse.Namespace(prompt_version="1.6"))
        self.assertLess(len(prompt),len(b.system_text(b.argparse.Namespace(prompt_version="1.5"))))
        for case in b.STANDARD:
            body=b.payload("mock",case,"default",prompt,True)
            self.assertEqual(body["integrations"],["mcp/cybersec-kb"])
            self.assertEqual(body["system_prompt"],prompt)
        self.assertNotIn("T1685.005",prompt)

    def test_prompt17(self):
        b=load_module(HERE/"bench.py")
        old=b.system_text(b.argparse.Namespace(prompt_version="1.6"))
        new=b.system_text(b.argparse.Namespace(prompt_version="1.7"))
        self.assertTrue(new.startswith(old))
        self.assertIn("Только для развёрнутого анализа",new)
        self.assertIn("SHA-256",new)
        for case in b.STANDARD:
            a=b.payload("mock",case,"off",old,True)
            z=b.payload("mock",case,"off",new,True)
            self.assertEqual(a,{**z,"system_prompt":old})
        self.assertNotIn("T1685.005",new)
        self.assertNotIn("AD-01",new)
        self.assertNotIn("81 с",new)

    def test_rag_prompt_versions(self):
        b=load_module(HERE/"bench.py")
        self.assertEqual(b.rag_system(b.argparse.Namespace()),("books-rag-1.0",b.RAG_SYSTEM))
        ident,prompt=b.rag_system(b.argparse.Namespace(rag_prompt_version="1.1"))
        self.assertEqual(ident,"books-rag-1.1")
        self.assertTrue(prompt.startswith(b.RAG_SYSTEM))
        self.assertIn("обрывается",prompt)
        with self.assertRaises(ValueError):
            b.rag_system(b.argparse.Namespace(rag_prompt_version="invalid"))

    def test_v4_filtered(self):
        b=load_module(HERE/"bench.py")
        result=b.diagnostics("codes",dict(output=[dict(type="message",content="A=RC4\nB=PRIVATE"),
            dict(type="tool_call",arguments=dict(ids=["ETYPES:17","PRIVATE"],text="PRIVATE"))]),[])
        self.assertNotIn("PRIVATE",str(result))
        self.assertIn("ETYPES:17",str(result))
        self.assertIn("A=RC4",result["observed"])

    def test_v4_resume(self):
        b=load_module(HERE/"bench.py")
        kb=load_module(HERE/"kb.py")
        with tempfile.TemporaryDirectory() as d:
            args=b.argparse.Namespace(case="linux",out=Path(d),model=["mock"],mode=["default"],repeat=3,
                    menu=False,template=False,plain=True,diagnostics=True)
            ok=dict(output=[dict(type="tool_call",tool="linux_lookup"),dict(type="message",content="PAIR=AC\nREAD=UNKNOWN")])
            with patch.object(b,"short_request",side_effect=[RuntimeError("MCP_LIMIT: second tool"),RuntimeError("CASE_TIMEOUT: test"),ok]),patch.object(b,"recover",return_value=True) as check:
                self.assertEqual(b.run_suite(args,kb),1)
                self.assertEqual(check.call_count,2)
            import csv
            with next(Path(d).rglob("runs.csv")).open(encoding="utf-8-sig") as f:
                rows=list(csv.DictReader(f,delimiter=";"))
            self.assertEqual([float(r["score"]) for r in rows],[0,0,100])

    def test_short_guard(self):
        import io
        b=load_module(HERE/"bench.py")
        self.assertTrue(b.payload("demo","codes","default","test")["stream"])
        one=b'data: {"type":"tool_call.start","tool":"linux_lookup"}\n\ndata: {"type":"tool_call.success"}\n\n'
        end=b'data: {"type":"chat.end","result":{"output":[]}}\n\n'
        with self.assertRaisesRegex(RuntimeError,"MCP_LIMIT"):
            b.read_ad01_stream(io.BytesIO(one+one+end),b.SingleCallGuard())
        self.assertEqual(b.read_ad01_stream(io.BytesIO(one+end),b.SingleCallGuard()),{"output":[]})
        self.assertEqual(b.read_ad01_stream(io.BytesIO(one+one+end),None),{"output":[]})

    def test_ad01_sse(self):
        import io
        b=load_module(HERE/"bench.py")
        def packet(kind,**kw):
            return b"event: "+kind.encode()+b"\r\ndata: "+json.dumps(dict(type=kind,**kw),ensure_ascii=False).encode()+b"\r\n\r\n"
        chunk=packet("message.delta",content="Тест")
        end=packet("chat.end",result=dict(output=[]))
        got=[]
        res=b.read_ad01_stream(io.BytesIO(b": heartbeat\n\n"+chunk+end),lambda k,e:got.append(e["content"]))
        self.assertEqual(got,["Тест"])
        self.assertEqual(res,dict(output=[]))
        for raw in (chunk,packet("error")+end):
            with self.assertRaises(RuntimeError):
                b.read_ad01_stream(io.BytesIO(raw),None)

    def test_ad01_timeout(self):
        b=load_module(HERE/"bench.py")
        kb=load_module(HERE/"kb.py")
        def interrupt(*args,notify):
            self.assertTrue(args[1]["stream"])
            notify("tool_call.start",dict(tool="code_batch"))
            notify("reasoning.delta",dict(content="HIDDEN"))
            notify("message.delta",dict(content="Текст"))
            raise TimeoutError
        with tempfile.TemporaryDirectory() as d:
            args=b.argparse.Namespace(model=["mock"],host="127.0.0.1",port=1234,timeout=1,
                                      send_token=False,out=Path(d),plain=True)
            with patch.object(b,"request",side_effect=interrupt),self.assertRaisesRegex(RuntimeError,"тайм-аут"):
                b.run_ad01(args,kb,"default")
            self.assertFalse(list(Path(d).glob("*/analysis.txt")))
            text=next(Path(d).glob("*/analysis.partial.txt")).read_text(encoding="utf-8-sig")
            self.assertIn("Текст",text)
            self.assertNotIn("HIDDEN",text)

    def test_ad01_managed(self):
        b=load_module(HERE/"bench.py")
        kb=load_module(HERE/"kb.py")
        evidence=b.managed_ad01_evidence(kb)
        self.assertEqual(evidence["incident_facts"]["count"],13)
        self.assertEqual(evidence["incident_facts"]["span_s"],508)
        self.assertEqual(len(evidence["event_batch"]["items"]),9)
        self.assertTrue(any(x["id"]=="KRB:0x18" for x in evidence["code_batch"]["items"]))
        with tempfile.TemporaryDirectory() as d:
            args=b.argparse.Namespace(model=["mock"],host="127.0.0.1",port=1234,timeout=10,
                send_token=False,out=Path(d),plain=True,prompt_version="1.6",
                ad01_managed=True,ad01_timeout=10)
            answer="\n".join(f"## {i}. Section" for i in range(1,13))+"\n[END-AD01]"
            with patch.object(b,"request",return_value=dict(output=[dict(type="message",content=answer)])) as api:
                self.assertEqual(b.run_ad01(args,kb,"off",True),0)
                body=api.call_args.args[1]
                self.assertEqual(body["integrations"],[])
                self.assertIn("Локальный справочный пакет",body["input"])
                self.assertNotIn("Reviewer",body["input"])
                self.assertEqual(body["reasoning"],"off")
            report=next(Path(d).glob("*/analysis.txt")).read_text(encoding="utf-8-sig")
            self.assertIn("strategy   managed",report)
            self.assertIn("local_checks   3",report)
            self.assertTrue(list(Path(d).glob("*/evidence.json")))

    def test_managed_rag(self):
        b=load_module(HERE/"bench.py")
        kb=load_module(HERE/"kb.py")
        item=dict(title="Synthetic",file="sample.pdf",page=3,fragment=1,sha256="digest",text="Audit logs preserve evidence.",cosine=0.8)
        with tempfile.TemporaryDirectory() as d:
            args=b.argparse.Namespace(rag_query="What are audit logs?",rag_search="audit logs",
                rag_strategy="hybrid",rag_reasoning="off",rag_timeout=10,model=["mock"],
                host="127.0.0.1",port=1234,send_token=False,timeout=10,plain=True,
                out=Path(d),data_dir=Path(d))
            original=kb.DB
            with patch.object(kb,"books_hybrid",return_value=dict(state="found",items=[item])) as retrieval, patch.object(
                b,"request",return_value=dict(output=[dict(type="message",content="Evidence [S1]")],stats={"input_tokens":100})) as api:
                self.assertEqual(b.run_rag(args,kb),0)
                self.assertEqual(retrieval.call_args.args[0],"audit logs")
                body=api.call_args.args[1]
                self.assertEqual(body["integrations"],[])
                self.assertEqual(body["reasoning"],"off")
                self.assertEqual(json.loads(body["input"])["sources"][0]["page"],3)
            self.assertEqual(kb.DB,original)
            report=json.loads(next(Path(d).glob("*/summary.json")).read_text(encoding="utf-8"))
            self.assertEqual(report["citations"],["S1"])
            self.assertEqual(report["source_count"],1)
            self.assertEqual(report["stats"]["input_tokens"],100)
            self.assertFalse(list(Path(d).glob("*/analysis.partial.txt")))
            args.rag_prompt_version="1.1"
            args.rag_strategy="hybrid"
            with patch.object(kb,"books_hybrid",return_value=dict(state="found",items=[item])), patch.object(
                b,"request",return_value=dict(output=[dict(type="message",content="Evidence [S1]")])) as api:
                self.assertEqual(b.run_rag(args,kb),0)
                self.assertEqual(api.call_args.args[1]["system_prompt"],b.RAG_SYSTEM_11)
            reports=[json.loads(x.read_text(encoding="utf-8")) for x in Path(d).glob("*/summary.json")]
            self.assertIn("books-rag-1.1",[x["prompt_id"] for x in reports])
            args.rag_strategy="none"
            with patch.object(kb,"books_hybrid") as retrieval, patch.object(
                b,"request",return_value=dict(output=[dict(type="message",content="General knowledge")])) as api:
                self.assertEqual(b.run_rag(args,kb),0)
                retrieval.assert_not_called()
                self.assertEqual(json.loads(api.call_args.args[1]["input"])["sources"],[])
            args.rag_strategy="hybrid"
            with patch.object(kb,"books_hybrid",return_value=dict(state="stale")),patch.object(b,"request") as api:
                with self.assertRaisesRegex(ValueError,"stale"):
                    b.run_rag(args,kb)
                api.assert_not_called()
        self.assertTrue(b.rag_citations("no refs",[dict(id="S1")])["missing"])
        self.assertEqual(b.rag_citations("bad [S2]",[dict(id="S1")])["unknown"],["S2"])

    def test_ad01_guard(self):
        b=load_module(HERE/"bench.py")
        got=[]
        guard=b.Ad01Guard(lambda k,e:got.append(k),2)
        guard("tool_call.start",{})
        guard("tool_call.start",{})
        with self.assertRaisesRegex(RuntimeError,"AD01_MCP_LIMIT"):
            guard("tool_call.start",{})
        self.assertEqual(len(got),2)
        guard.cancel()
        with self.assertRaisesRegex(RuntimeError,"CANCELLED"):
            guard("message.delta",{"content":"late"})
        with self.assertRaisesRegex(RuntimeError,"AD01_MCP_LIMIT"):
            b.Ad01Guard(lambda k,e:None,0)("tool_call.start",{})

    def test_ad01_structure(self):
        b=load_module(HERE/"bench.py")
        eleven="\n".join(f"## {i}. Title" for i in range(1,12))
        issues=b.ad01_structure(eleven+"\n12. Action\n2. Сохранить,")
        self.assertEqual(len(issues),2)
        self.assertIn("12",issues[0])
        whole=eleven+"\n## 12. Sources\nText."
        self.assertFalse(b.ad01_structure(whole))
        self.assertTrue(b.ad01_structure(whole,True))
        self.assertFalse(b.ad01_structure(whole+"\n[END-AD01]",True))

    def test_model_snapshot(self):
        b=load_module(HERE/"bench.py")
        data=dict(models=[dict(type="llm",key="demo",path="PRIVATE",capabilities={"reasoning":{"allowed_options":["on","off"]}},
             loaded_instances=[dict(id="warm",config=dict(context_length=32768,flash_attention=False))]),
             dict(type="llm",key="cold")])
        args=b.argparse.Namespace(model=["warm"],host="127.0.0.1",port=1234,send_token=False)
        with patch.object(b,"request",return_value=data) as api:
            rows=b.inspect_model(args)
            self.assertIsNone(api.call_args.args[1])
        self.assertEqual(rows[0]["context_length"],32768)
        self.assertEqual(rows[0]["reasoning"],["on","off"])
        self.assertIs(rows[0]["flash_attention"],False)
        self.assertNotIn("PRIVATE",str(rows))
        self.assertFalse(b.model_snapshot(data,"cold")[0]["loaded"])
        self.assertFalse(b.model_snapshot(data,"unknown"))

    def test_prompt15_ad01(self):
        b=load_module(HERE/"bench.py")
        kb=load_module(HERE/"kb.py")
        with tempfile.TemporaryDirectory() as d:
            args=b.argparse.Namespace(model=["mock"],host="127.0.0.1",port=1234,timeout=10,
                send_token=False,out=Path(d),plain=True,prompt_version="1.5")
            answer="\n".join(f"## {i}. Section" for i in range(1,13))+"\n[END-AD01]"
            with patch.object(b,"request",return_value=dict(output=[dict(type="message",content=answer)])) as api:
                self.assertEqual(b.run_ad01(args,kb,"default",True),0)
                body=api.call_args.args[1]
                self.assertNotIn("reasoning",body)
                self.assertEqual(body["system_prompt"],(HERE/"prompts/System-Prompt-RU-1.5.txt").read_text(encoding="utf-8-sig"))
                self.assertNotIn("Finance",body["system_prompt"])
                self.assertEqual(body["integrations"],["mcp/cybersec-kb"])
                self.assertEqual((body["temperature"],body["max_output_tokens"]),(0,6144))
            report=next(Path(d).glob("AD-01-*/analysis.txt")).read_text(encoding="utf-8-sig")
            for key in ("prompt_version   1.5","system_id","task_id","server_default"):
                self.assertIn(key,report)

    def test_lab_ad01(self):
        b=load_module(HERE/"bench.py")
        kb=load_module(HERE/"kb.py")
        with tempfile.TemporaryDirectory() as d:
            args=b.argparse.Namespace(model=["mock"],host="127.0.0.1",port=1234,timeout=10,
                                      send_token=False,out=Path(d),plain=True)
            data=dict(output=[dict(type="reasoning",content="HIDDEN"),
                              dict(type="tool_call",tool="incident_facts",output="PRIVATE"),
                              dict(type="message",content="Заключение")])
            with patch.object(b,"request",return_value=data) as api:
                b.run_ad01(args,kb,"off")
                body=api.call_args.args[1]
                self.assertEqual(body["input"],(HERE/"examples/ad01/LMStudio-AD-01.txt").read_text(encoding="utf-8-sig"))
                self.assertEqual(body["reasoning"],"off")
                self.assertEqual(body["integrations"],["mcp/cybersec-kb"])
            result=next(Path(d).glob("AD-01-*/analysis.txt")).read_text(encoding="utf-8-sig")
            self.assertIn("Заключение",result)
            self.assertIn("incident_facts",result)
            self.assertNotIn("HIDDEN",result)
            self.assertNotIn("PRIVATE",result)

    def test_lab_menu(self):
        import io
        bench=load_module(HERE/"bench.py")
        kb=load_module(HERE/"kb.py")
        data={"models":[dict(type="embedding",key="skip"),dict(type="llm",key="cold"),
                        dict(type="llm",key="base",loaded_instances=[dict(id="warm")])]}
        self.assertEqual(bench.available_models(data),[("warm",True),("cold",False)])
        with tempfile.TemporaryDirectory() as folder:
            args=bench.argparse.Namespace(model=None,host="127.0.0.1",port=1234,plain=True,
                  template=False,send_token=False,repeat=1,out=Path(folder),data_dir=Path(folder),timeout=10,menu=True)
            answer=dict(output=[dict(type="tool_call",tool="code_batch"),
                        dict(type="message",content="A=AES128\nB=RC4\nC=KDC_ERR_KEY_EXPIRED")])
            original=kb.DB
            with patch.object(bench,"request",side_effect=[data]+[answer]*4) as api,patch.object(sys,"stdout",io.StringIO()) as output,patch("builtins.input",side_effect=["1","1","8","2","2","5","6","0"]):
                self.assertEqual(bench.menu(args,kb),0)
            self.assertEqual(kb.DB,original)
            self.assertEqual(args.model,["warm"])
            self.assertIn("PASS",output.getvalue())
            self.assertNotIn("Ошибка",output.getvalue())
            self.assertEqual([x.args[1].get("reasoning","default") for x in api.call_args_list[1:]],
                             ["default","off","off","default"])
            self.assertEqual(len(list(Path(folder).glob("KB-*/runs.csv"))),1)

    def test_lab_models_endpoint(self):
        bench=load_module(HERE/"bench.py")
        with patch.object(bench.http.client,"HTTPConnection") as conn:
            resp=conn.return_value.getresponse.return_value
            resp.status=200
            resp.read.return_value=b'{"models":[]}'
            self.assertEqual(bench.request(1235,None,2),{"models":[]})
            self.assertEqual(conn.return_value.request.call_args.args,("GET","/api/v1/models"))

    def test_bench_host(self):
        bench=load_module(HERE/"bench.py")
        for invalid in ("https://localhost","8.8.8.8","10.0.0.1:1235","127.1","169.254.169.254"):
            with self.assertRaises(bench.argparse.ArgumentTypeError):
                bench.api_host(invalid)
        with patch.dict(os.environ,LM_API_TOKEN="test"),patch.object(bench.http.client,"HTTPConnection") as conn:
            response=conn.return_value.getresponse.return_value
            response.status=200
            response.read.return_value=b"{}"
            for host,allow,auth in (("192.168.1.20",False,False),("10.0.0.2",True,True),("127.0.0.1",False,True)):
                bench.request(1235,{},5,host,allow)
                conn.assert_called_with(host,1235,timeout=5)
                self.assertEqual("Authorization" in conn.return_value.request.call_args.args[3],auth)

    def test_trace(self):
        bench=load_module(HERE/"bench.py")
        self.assertNotIn("bdu",bench.STANDARD)
        entry=dict(id="CVE-2021-44228",state="found",total=1,matches=[dict(id="BDU:2021-05969")])
        call=dict(type="tool_call",tool="bdu_lookup",provider_info=dict(plugin_id="mcp/cybersec-kb"),
                  arguments=dict(id=entry["id"]),output=json.dumps([dict(type="text",text=json.dumps(entry))]))
        msg=dict(type="message",content="STATE=FOUND\nTOTAL=1\nBDU=BDU:2021-05969\nHOST=UNKNOWN")
        def score(*items):
            return bench.evaluate("bdu",dict(output=list(items)))
        self.assertTrue(score(call,msg)["passed"])
        self.assertFalse(score(call,call,msg)["passed"])
        self.assertFalse(score(call,dict(msg,content=msg["content"].replace("UNKNOWN","YES")))["passed"])
        for key,value in (("arguments",{}),("provider_info",{}),("output","error"),
                          ("output",dict(entry,total=2)),("output",dict(entry,state="not_loaded"))):
            self.assertFalse(score(dict(call,**{key:value}),msg)["passed"])

    def test_terminal_cleanup(self):
        import io
        kb=load_module(HERE/"kb.py")
        stream=io.StringIO()
        with patch.object(sys,"stderr",stream),patch.object(stream,"isatty",return_value=True),patch.dict(os.environ,TERM="xterm"):
            with self.assertRaises(KeyboardInterrupt):
                with kb.Activity("test") as activity:
                    activity.meter(5,10,1)
                    self.assertIn("50.0%",activity.label)
                    activity.draw("progress")
                    raise KeyboardInterrupt
            self.assertFalse(activity.worker.is_alive())
            self.assertTrue(stream.getvalue().endswith("\r"))

    def test_cli_modes(self):
        with tempfile.TemporaryDirectory() as d:
            kb=shutil.copy(HERE/"kb.py",d)
            def cli(*args):
                return subprocess.run([sys.executable,"-I","-B",kb,*args],capture_output=True,timeout=20)
            plain=cli("status")
            self.assertFalse(json.loads(plain.stdout)["ready"])
            self.assertIn("Для ATT&CK",plain.stdout.decode("utf-8"))
            self.assertIn("Для ATT&CK",cli("status","--compact").stdout.decode("utf-8"))
            panel=cli("status","--ui")
            self.assertEqual(plain.returncode,panel.returncode)
            self.assertIn(b"MISSING",panel.stdout)
            self.assertNotIn(b"\x1b",panel.stdout)
            self.assertEqual(panel.stderr,b"")
            self.assertEqual(cli("status","--compact","--ui").returncode,2)
            self.assertEqual(cli("serve","--ui").returncode,2)
            source=Path(d)/"fixture.json"
            source.write_bytes(fixture())
            updated=cli("update","--only","attack","--file",str(source),"--ui")
            self.assertEqual(updated.returncode,0,updated.stderr)
            self.assertIn(b"OK",updated.stdout)
            self.assertTrue(json.loads(cli("status","--compact").stdout)["ready"])

class CompactTestResult(unittest.TextTestResult):
    """Group results; let unittest retain full failures and buffered diagnostics."""
    def __init__(self,stream,descriptions,verbosity):
        super().__init__(stream,descriptions,verbosity)
        self.showAll=self.dots=False
        self.group=None
        self.started=0
        self.baseline=(0,0,0,0,0,0)

    def totals(self):
        return (self.testsRun,len(self.failures),len(self.errors),len(self.skipped),
                len(self.expectedFailures),len(self.unexpectedSuccesses))

    def color(self,label,code):
        if (self.stream.isatty() and "NO_COLOR" not in os.environ
                and os.getenv("TERM")!="dumb"
                and (os.name!="nt" or os.getenv("MSYSTEM") or os.getenv("WT_SESSION"))):
            return f"\033[{code}m{label}\033[0m"
        return label

    def flush_group(self):
        if self.group is None:
            return
        n,f,e,skip,xfail,xpass=(a-b for a,b in zip(self.totals(),self.baseline))
        bad=f+e+xpass
        status=self.color("FAIL",91) if bad else self.color("SKIP",93) if skip or xfail else self.color("PASS",92)
        notes=[]
        if f: notes.append(f"failures {f}")
        if e: notes.append(f"errors {e}")
        if skip: notes.append(f"skipped {skip}")
        if xfail: notes.append(f"expected failures {xfail}")
        if xpass: notes.append(f"unexpected successes {xpass}")
        suffix=" / "+", ".join(notes) if notes else ""
        self.stream.writeln(f"  {status}  {self.group:<22} {n:>3} tests  {time.monotonic()-self.started:>7.2f} s{suffix}")
        self.stream.flush()
        self.group=None

    def startTest(self,test):
        name=test.__class__.__name__
        if name!=self.group:
            self.flush_group()
            self.group=name
            self.started=time.monotonic()
            self.baseline=self.totals()
        super().startTest(test)

    def stopTestRun(self):
        self.flush_group()
        super().stopTestRun()


class CompactTestRunner(unittest.TextTestRunner):
    resultclass=CompactTestResult

    def run(self,test):
        self.stream.writeln("\n  CYBERSEC-KB   /   LOCAL LAB   /   SELF-TEST")
        self.stream.writeln(f"  {test.countTestCases()} tests / offline synthetic fixtures")
        self.stream.writeln("  ----------------------------------------------------------")
        self.stream.flush()
        return super().run(test)


class TestDisplayTests(unittest.TestCase):
    def test_compact_success_and_failure(self):
        import io
        class Demo(unittest.TestCase):
            def test_ok(self):
                print("EXPECTED NEGATIVE FIXTURE")
            def test_bad(self):
                print("FAILURE DIAGNOSTIC")
                self.fail("synthetic failure")
        stream=io.StringIO()
        result=CompactTestRunner(stream=stream,buffer=True).run(
            unittest.TestSuite([Demo("test_ok")]))
        self.assertTrue(result.wasSuccessful())
        self.assertIn("PASS",stream.getvalue())
        self.assertNotIn("EXPECTED NEGATIVE FIXTURE",stream.getvalue())
        stream=io.StringIO()
        # unittest echoes failed buffered output to stdout; capture this nested run.
        with patch("sys.stdout",io.StringIO()),patch("sys.stderr",io.StringIO()):
            result=CompactTestRunner(stream=stream,buffer=True).run(
                unittest.TestSuite([Demo("test_bad")]))
        self.assertFalse(result.wasSuccessful())
        self.assertIn("FAIL",stream.getvalue())
        self.assertIn("FAILURE DIAGNOSTIC",stream.getvalue())
        self.assertIn("synthetic failure",stream.getvalue())


if __name__ == "__main__":
    # Keep unittest selection, --failfast, -k, --verbose and --quiet compatible.
    detailed=any(x in ("-v","--verbose","-q","--quiet") for x in sys.argv[1:])
    if detailed:
        unittest.main(verbosity=2)
    else:
        unittest.main(testRunner=CompactTestRunner,verbosity=1,buffer=True)
