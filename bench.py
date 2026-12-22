"""Repeatable local LM Studio micro-tests. Standard library only."""
import argparse
import csv
import datetime
import hashlib
import html
import http.client
import json
import os
from pathlib import Path
import re
import statistics
import sys
import time

CASES={
"clock":("incident_facts","""Запись 2. Есть ли данные о скорости в Мбит/с? Для неизвестного значения напиши UNKNOWN.
Верни SPAN (секунды от начала до конца), GIB (целое число), MBPS, PROTOCOL (транспорт или UNKNOWN).
Журнал одного дня UTC
11:00:00 WS9 Security EventID 4624
LogonType=3

11:01:35 FW
DestinationPort=443
BytesOut=8589934592""",{"SPAN":"95","GIB":"8","MBPS":"UNKNOWN","PROTOCOL":"UNKNOWN"}),
"evidence":("incident_facts","""Сверь утверждения 1.LogonType=2 и 2.Protocol=TCP через checks. Для TYPE и TCP верни MATCH, MISMATCH или MISSING. Для COPY реши, доказано ли копирование (YES/UNKNOWN).
Журнал одного дня UTC
14:00:00 FS3 Security EventID 4624
LogonType=3
TargetLogonId=0x75
14:00:10 FS3 Security EventID 5140
SubjectLogonId=0x75
ShareName=Public""",{"TYPE":"MISMATCH","TCP":"MISSING","COPY":"UNKNOWN"}),
"codes":("code_batch","""Сопоставь ETYPE:17 с A, ETYPE:0x17 с B и KRB:0x17 с C. Запиши для A и B только RC4 или AES128 или AES256. Для C верни символьный код KDC без пояснения.""",
{"A":"AES128","B":"RC4","C":"KDC_ERR_KEY_EXPIRED"}),
"attack":("attack_evidence","""По локальному снимку ATT&CK установи STATE для T1070.001, NEW для активной замены либо NONE, BAD для статуса T9999.999. Статусы на английском как в базе.""",
{"STATE":"REVOKED","NEW":"T1685.005","BAD":"NOT_FOUND"}),
"linux":("linux_lookup","""Сверь AUDIT:PATH и AUDIT:CWD. На одном узле в одной загрузке три записи.
A CWD msg=audit(1780000000.010:45)
B PATH msg=audit(1780000000.010:46)
C PATH msg=audit(1780000000.010:45)
Для PAIR верни две буквы по алфавиту без пробела для частей одного события. Для READ верни YES либо UNKNOWN, если чтение файла не установлено.""",
{"PAIR":"AC","READ":"UNKNOWN"})
}
STATS=("input_tokens","total_output_tokens","reasoning_output_tokens","tokens_per_second","time_to_first_token_seconds")
BASE=Path(__file__).resolve().parent
def payload(model,case,mode,prompt):
    name,text,expected=CASES[case]
    message=("Контрольный тест. Используй только локальный cybersec-kb. Не обращайся к документам. "
             "Вызови "+name+" один раз. Ответ строго отдельными строками KEY=VALUE, без разметки. "
             "Ключи "+", ".join(expected)+".\n"+text)
    body=dict(model=model,input=message,system_prompt=prompt,store=False,stream=False,
              integrations=["mcp/cybersec-kb"],temperature=0,max_output_tokens=4096)
    if mode!="default":
        body["reasoning"]=mode
    return body

def request(port,body,timeout):
    headers={"Content-Type":"application/json"}
    if token:=os.getenv("LM_API_TOKEN"):
        headers["Authorization"]="Bearer "+token
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=timeout)
    try:
        conn.request("POST","/api/v1/chat",json.dumps(body).encode(),headers)
        reply=conn.getresponse()
        if reply.status!=200:
            raise RuntimeError("HTTP "+str(reply.status))
        raw=reply.read(8*1024*1024+1)
        if len(raw)>8*1024*1024:
            raise ValueError("Response size")
        return json.loads(raw)
    finally:
        conn.close()

def evaluate(case,data):
    tool,_,answers=CASES[case]
    calls=[]
    invalid=0
    message=[]
    for item in data["output"]:
        t=item["type"]
        if t=="message":
            message.append(item["content"])
        elif t=="tool_call":
            calls.append(item)
        elif t=="invalid_tool_call":
            invalid+=1
    values={}
    extra=False
    for line in "\n".join(message).upper().splitlines():
        if not line.strip(): continue
        m=re.fullmatch(r"\s*([A-Z]+)\s*=\s*([A-Z0-9_.]+)\s*",line)
        if not m or m[1] not in answers:
            extra=True
        elif m[1] in values:
            extra=True
            values[m[1]]=None
        else:
            values[m[1]]=m[2]
    wrong=[k for k,v in answers.items() if values.get(k)!=v]
    correct=len(answers)-len(wrong)
    route=(len(calls)==1 and calls[0].get("tool")==tool and invalid==0 and
           (calls[0].get("provider_info") or {}).get("plugin_id","mcp/cybersec-kb")=="mcp/cybersec-kb")
    return dict(status="ok" if message else "no_answer",correct=correct,possible=len(answers),
                wrong=" ".join(wrong),format_ok=not extra and set(values)==set(answers),
                tools=" ".join(str(t.get("tool","?"))[:64] for t in calls),invalid_calls=invalid,
                route_ok=route,passed=not wrong and not extra and route,
                **{k:(data.get("stats") or {}).get(k) for k in STATS})

def safe_cell(x):
    s=str(x) if x is not None else ""
    return "'"+s if s.lstrip().startswith(("=","+","-","@")) else s

def report(root,rows):
    cols=list(dict.fromkeys(k for r in rows for k in r))
    with (root/"runs.csv").open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.writer(f,delimiter=";")
        w.writerow(cols)
        for r in rows:
            w.writerow([safe_cell(r.get(k)) for k in cols])
    def table(records,keys):
        return ("<table><thead><tr>"+"".join("<th>"+html.escape(k)+"</th>" for k in keys)+"</tr></thead><tbody>"+
                "".join("<tr>"+"".join("<td>"+html.escape(str(r.get(k,"") if r.get(k) is not None else "—"))+"</td>"
                for k in keys)+"</tr>" for r in records)+"</tbody></table>")
    groups=[]
    for model,mode in dict.fromkeys((r["model"],r["mode"]) for r in rows):
        sub=[r for r in rows if (r["model"],r["mode"])==(model,mode)]
        good=[r for r in sub if r["status"]=="ok"]
        groups.append(dict(model=model,mode=mode,runs=len(sub),errors=len(sub)-len(good),
                      passed=sum(bool(r.get("passed")) for r in sub),
                      correct=sum(r.get("correct",0) for r in sub),possible=sum(r["possible"] for r in sub),
                      median_seconds=round(statistics.median(r["seconds"] for r in good),2) if good else None))
    page="""<!doctype html><html lang="ru"><meta charset="utf-8"><title>CyberSec-KB · Тест</title>
<style>body{font:15px system-ui;background:#f6f8fb;color:#12263e;margin:32px}
td,th{text-align:left;padding:9px;border-bottom:1px solid #d4dee5}table{background:white;border-collapse:collapse}
th{background:#173653;color:white}tr:hover{background:#d2eeea}h2{margin-top:36px}</style>
<h1>CyberSec-KB · Локальные тесты</h1><p>Доля верных полей — correct / possible. В passed входят только точные ответы с требуемым вызовом и форматом. Медиана учитывает завершённые ответы.</p>"""
    page+=table(groups,list(groups[0]))+"<h2>Все запуски</h2>"+table(rows,cols)+"</html>"
    (root/"report.html").write_text(page,encoding="utf-8")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model",action="append",required=True)
    p.add_argument("--case",choices=list(CASES)+["all"],default="all")
    p.add_argument("--mode",action="append",choices=["default","off","on","low","medium","high"])
    p.add_argument("--repeat",type=int,choices=range(1,11),default=1)
    p.add_argument("--port",type=int,default=1234)
    p.add_argument("--timeout",type=int,default=1200)
    p.add_argument("--out",type=Path,default=BASE.parent/"Reports")
    args=p.parse_args()
    if not 1<=args.port<=65535 or args.timeout<1: p.error("port/timeout")
    prompt=(BASE/"prompts"/"System-Prompt-RU-1.4.txt").read_text(encoding="utf-8-sig")
    cases=CASES if args.case=="all" else [args.case]
    root=args.out/("KB-"+datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    root.mkdir(parents=True)
    print(root,flush=True)
    rows=[]
    for model in args.model:
        for mode in args.mode or ["default"]:
            for case in cases:
                for rep in range(1,args.repeat+1):
                    body=payload(model,case,mode,prompt)
                    row=dict(model=model,mode=mode,case=case,rep=rep,
                             possible=len(CASES[case][2]),prompt_id=hashlib.sha256((prompt+body["input"]).encode()).hexdigest()[:16])
                    start=time.monotonic()
                    try:
                        row.update(evaluate(case,request(args.port,body,args.timeout)))
                    except (OSError,http.client.HTTPException,RuntimeError,KeyError,TypeError,ValueError,AttributeError) as e:
                        row.update(status=str(e) if isinstance(e,RuntimeError) else type(e).__name__,passed=False)
                    row["seconds"]=round(time.monotonic()-start,3)
                    rows.append(row)
                    report(root,rows)
                    print(model,mode,case,rep,row["status"],"passed",row["passed"],row["seconds"],"s",flush=True)
                    if row["status"] not in ("ok","no_answer"):
                        return 2
    return 0 if all(r["passed"] for r in rows) else 1

if __name__=="__main__":
    sys.exit(main())
