package main
import (
 "context"
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "time"
 app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
 infra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
)
var probes=map[string]map[string]string{
"java":{
"WebProbe.java":`import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.sql.Connection;
import java.io.*;
import java.net.URL;
import javax.xml.parsers.DocumentBuilderFactory;
public class WebProbe {
 public void handle(HttpServletRequest request, HttpServletResponse response, Connection db) throws Exception {
  db.createStatement().executeQuery("SELECT * FROM items WHERE id=" + request.getParameter("id"));
  Runtime.getRuntime().exec(request.getParameter("cmd"));
  new URL(request.getParameter("url")).openStream();
  response.getWriter().print(request.getParameter("html"));
  response.sendRedirect(request.getParameter("redirect"));
  new FileInputStream(request.getParameter("file"));
  new ObjectInputStream(request.getInputStream()).readObject();
  DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(request.getInputStream());
 }
}
`,
"SpringProbe.java":`import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import java.sql.Connection;
@RestController
class SpringProbe {
 @GetMapping("/items")
 public Object get(@RequestParam("q") String q, Connection db) throws Exception {
  return db.createStatement().executeQuery("SELECT * FROM items WHERE id=" + q);
 }
}
`,
},
"python":{
"web_probe.py":`from flask import Flask, request, render_template_string, redirect
import sqlite3, subprocess, requests, pickle, yaml
from lxml import etree
app = Flask(__name__)
@app.route('/audit', methods=['POST'])
def audit():
    sqlite3.connect(':memory:').execute('SELECT * FROM items WHERE id=' + request.args['id'])
    subprocess.run(request.args['cmd'], shell=True)
    requests.get(request.args['url'])
    eval(request.args['code'])
    pickle.loads(request.data)
    yaml.load(request.data, Loader=yaml.Loader)
    open(request.args['file']).read()
    etree.fromstring(request.data, etree.XMLParser(resolve_entities=True, no_network=False))
    return render_template_string(request.args['template'])
@app.route('/reflect')
def reflect():
    return '<p>' + request.args['value'] + '</p>'
@app.route('/redirect')
def go():
    return redirect(request.args['url'])
`,
},
"go":{
"go.mod":"module example.org/coverageprobe\n\ngo 1.23\n",
"main.go":`package main
import("net/http";"database/sql";"os/exec";"os";"html/template")
var db *sql.DB
var tpl = template.Must(template.New("test").Parse("{{.}}"))
func handler(w http.ResponseWriter, r *http.Request) {
 q := r.FormValue("q")
 db.Query("SELECT * FROM items WHERE id="+q)
 exec.Command("sh", "-c", r.FormValue("cmd")).Run()
 http.Get(r.FormValue("url"))
 os.ReadFile(r.FormValue("file"))
 tpl.Execute(w, template.HTML(r.FormValue("html")))
 http.Redirect(w, r, r.FormValue("redirect"), 302)
}
func main(){ http.HandleFunc("/audit", handler) }
`,
},
"cpp":{
"web_probe.c":`#include <stdio.h>
#include <stdlib.h>
typedef struct sqlite3 sqlite3;
extern int sqlite3_exec(sqlite3*, const char*, int (*)(void*,int,char**,char**),void*,char**);
void handler(sqlite3 *db) {
 char *q = getenv("QUERY_STRING");
 printf("Content-Type: text/html\n\n%s", q);
 system(q);
 sqlite3_exec(db, q, 0, 0, 0);
}
void memory_probe(void) {
 char *buffer=malloc(32);
 if (!buffer) return;
 free(buffer);
 puts(buffer);
 free(buffer);
}
`,
"memory_probe.cpp":`#include <string>
#include <cstdio>
const char *expired_string() {
 std::string value = "temporary";
 return value.c_str();
}
int *expired_address() {
 int local = 1;
 return &local;
}
void expired_temporary() {
 const char *p = std::string("temporary").c_str();
 puts(p);
}
`,
},
}
func main(){
 outDir:="/home/iot/opt/ASM/SkyShield/.local/dev-runtime/verification/static-coverage-review"
 if value:=os.Getenv("SKYSHIELD_COVERAGE_PROBE_OUTPUT");value!="" {outDir=value}
 scanner:=infra.NewNativeStaticScanner()
 for _,lang:=range strings.Split(os.Args[1],","){
  files:=[]app.SourceFile{}
  for name,content:=range probes[lang]{files=append(files,app.SourceFile{Path:name,Text:true,Content:[]byte(content),Size:int64(len(content)),SHA256:fmt.Sprintf("%x",sha256.Sum256([]byte(content)))})}
  suffix:=""
  if len(os.Args)>2 {
   entries,err:=os.ReadDir(os.Args[2]);if err!=nil{panic(err)}
   for _,entry:=range entries{if strings.HasSuffix(entry.Name(),".jar") {content,err:=os.ReadFile(filepath.Join(os.Args[2],entry.Name()));if err!=nil{panic(err)};files=append(files,app.SourceFile{Path:"lib/"+entry.Name(),Text:false,Content:content,Size:int64(len(content)),SHA256:fmt.Sprintf("%x",sha256.Sum256(content))})}}
   suffix="-with-deps"
  }
  langs,_:=json.Marshal([]string{lang});ctx,cancel:=context.WithTimeout(context.Background(),10*time.Minute)
  result:=scanner.Scan(ctx,app.StaticScan{ID:"coverage-review",RevisionID:"00000000-0000-4000-8000-000000000001",Languages:langs},files,func(phase string){fmt.Println(phase)})
  cancel();bytes,_:=json.MarshalIndent(result,"","  ");if err:=os.WriteFile(filepath.Join(outDir,lang+suffix+"-web-probe.json"),bytes,0600);err!=nil{panic(err)}
  fmt.Printf("%s: status=%s, findings=%d\n",lang,result.Results[0].Status,len(result.Findings))
  for _,f:=range result.Findings{var evidence app.CodeEvidence;_ = json.Unmarshal(f.Evidence,&evidence);fmt.Printf("  %s at %s:%d\n",f.RuleID,evidence.Path,evidence.StartLine)}
 }
}
