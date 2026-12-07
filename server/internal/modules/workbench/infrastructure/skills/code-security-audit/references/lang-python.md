# 语言专项：Python

Python 特性漏洞重点：**动态执行(`eval`/`exec`)、不安全反序列化(`pickle`/`yaml`)、命令注入(`subprocess shell=True`)、SSTI(Jinja2)、路径遍历、格式化字符串/`format` 注入、动态属性**。通用类别见 `01`–`11`。source：`request.args/form/json/values/files/headers/cookies`(Flask/Django/FastAPI)、`sys.argv`/`os.environ`/`input()`/文件/网络/消息。

---

## PY.1 动态代码执行
| Sink | 风险 |
|------|------|
| `eval(user)` / `exec(user)` | 直接代码执行 |
| `compile` + exec | 同 |
| `__import__(user)` / `importlib.import_module(user)` | 加载任意模块 |
| `getattr(obj, user)()` / 属性链 | 沙箱逃逸、调用任意方法 |
| `input()`(Python 2) | 等价 eval |
| `pickle.loads`/`yaml.load` | 见 PY.2 |
```
grep -nE '\beval\(|\bexec\(|compile\(|__import__|importlib\.import_module|getattr\(|globals\(\)|locals\(\)|builtins'
```
判定：用户输入进 `eval`/`exec` = 高危 RCE；`getattr` + 用户属性名可构造沙箱逃逸链（`().__class__.__bases__...`/`__subclasses__`）。

## PY.2 不安全反序列化（高频 RCE）
| Sink | 风险 |
|------|------|
| `pickle.loads`/`cPickle`/`_pickle` | **任意代码执行**（`__reduce__`）；对不可信数据根本不该用 |
| `yaml.load(x)` 无 `Loader=SafeLoader` | 任意对象构造 RCE（CVE-2017-18342）；用 `yaml.safe_load` |
| `marshal.loads` | 可执行 code object |
| `shelve` / `dill` / `jsonpickle` | 底层 pickle，同样危险 |
| `torch.load` / `numpy.load(allow_pickle=True)` / joblib | ML 模型文件 pickle RCE |
| `pandas.read_pickle` | pickle |
```
grep -nE 'pickle\.loads|cPickle|_pickle|yaml\.load\(|marshal\.loads|shelve|dill|jsonpickle|torch\.load|allow_pickle\s*=\s*True|read_pickle|joblib\.load'
```
判定：不可信数据进 `pickle`/`yaml.load`(非 safe)/`marshal` = 高危 RCE；`yaml.load` 有 `SafeLoader` 或用 `safe_load` = 安全。

## PY.3 命令注入（见 01）
| Sink | 风险 |
|------|------|
| `os.system(user)` | shell 执行 |
| `subprocess.*(cmd, shell=True)` | **`shell=True` + 字符串拼接 = 注入核心** |
| `subprocess.Popen(user_str, shell=True)` / `call`/`run`/`check_output` | 同 |
| `os.popen` / `commands.*`(py2) / `pty.spawn` | shell |
```
grep -nE 'os\.system|os\.popen|subprocess\.(Popen|call|run|check_output|check_call)|shell\s*=\s*True|pty\.spawn|commands\.'
```
判定：`shell=True` + 拼接用户输入 = 高危；`shell=False`(默认) + list 参数 + 固定程序 = 较安全（仍看参数注入）。修复：`shell=False` + 参数列表，避免拼接。

## PY.4 SSTI（Jinja2/模板，见 01 §1.4）
- `render_template_string(user)`、`Template(user).render()`、`flask.render_template_string`、`jinja2.Environment(...).from_string(user)`。
- 探针 `{{7*7}}`→49；利用链 `{{config}}`、`{{''.__class__.__mro__[1].__subclasses__()...}}`、`{{request.application.__globals__}}` → RCE。
- Mako `${...}`、Tornado `{{...}}`、Django 模板较难 SSTI 但 `|safe` 关转义。
```
grep -nE 'render_template_string|from_string|Template\(|jinja2|Environment\(|autoescape'
```

## PY.5 SQL（见 01）
- `cursor.execute("... %s" % x)` / f-string / `.format()` 拼 SQL = 注入；`cursor.execute("...%s", (x,))` 参数化安全。
- Django ORM `filter()` 安全；`.raw()`/`.extra()`/`RawSQL`/`connection.cursor().execute` 拼接危险。
- SQLAlchemy `text("... "+x)` 危险；`text("...:x").bindparams(x=..)` 安全。
```
grep -nE 'execute\(.*%|execute\(.*\.format|execute\(f["'"'"']|\.raw\(|\.extra\(|RawSQL|text\('
```

## PY.6 路径遍历（见 04）
- `open(user)`、`os.path.join(base, user)`（user 为绝对路径会逃逸 base）、`send_file(user)`/`send_from_directory`(需正确用)、`os.path.normpath` 后未校验前缀。
```
grep -nE 'open\(|os\.path\.join|send_file|send_from_directory|normpath|Path\(|\.\.'
```
安全：`os.path.realpath` + 前缀校验；`send_from_directory` 用文件名白名单。

## PY.7 格式化字符串 / `str.format` 注入
- 用户控制**格式串**：`("%s" % user)` 一般安全，但 `user_format.format(obj)` 若 `user_format` 用户可控 → 可读对象属性（`{0.__class__.__init__.__globals__}` 泄露/污染）。
- f-string 用户不可控（编译期），但 `eval(f"...")` 危险。
```
grep -nE '\.format\(|% \(|f["'"'"']|Formatter\(\)'
```

## PY.8 SSRF / XXE / 反序列化 XML（见 04）
- SSRF：`requests.get(user)`/`urllib.request.urlopen`/`httpx`/`aiohttp`；默认跟重定向。
- XXE：`lxml.etree`(默认解析实体，需 `resolve_entities=False`/`no_network`)、`xml.sax`/`minidom`/`xmlrpc` → 用 **`defusedxml`**。
```
grep -nE 'requests\.(get|post)|urlopen|httpx|aiohttp|lxml|etree|minidom|xml\.sax|xmlrpc|defusedxml'
```

## PY.9 认证/授权/框架配置（见 02/10）
- Flask `debug=True` → Werkzeug console PIN RCE（暴露 `/console`）；Django `DEBUG=True` + `ALLOWED_HOSTS=['*']`。
- Flask `SECRET_KEY` 硬编码/弱 → session 伪造（cookie 是签名非加密，`flask-unsign` 可爆破/伪造）。
- Django `SECRET_KEY` 泄露 → 多种签名伪造。
- 装饰器顺序：`@app.route` 与 `@login_required` 顺序错误导致鉴权失效；DRF `permission_classes` 缺失。
- `@csrf_exempt`（见 05）。
```
grep -nE 'debug\s*=\s*True|DEBUG\s*=\s*True|SECRET_KEY|ALLOWED_HOSTS|login_required|permission_classes|csrf_exempt|IsAuthenticated'
```

## PY.10 其他
- **ReDoS**：`re` 无超时，复杂正则 + 长输入 CPU 耗尽。
- **XSS**：模板 `|safe`/`mark_safe`/`autoescape off`、`HttpResponse(user)` 返回 HTML（见 04）。
- **依赖**：`pip-audit`/`safety`；PyYAML<5.1、旧 Django/Flask（见 06）。
- **临时文件/tarfile**：`tarfile.extractall`（路径穿越 CVE-2007-4559）、`zipfile` ZipSlip。
```
grep -nE 'extractall|mark_safe|\|safe|autoescape|tarfile|zipfile'
```

---

## Python 审计输出要点
反序列化写清 `pickle`/`yaml.load`(非 safe)/`marshal` 入口与不可信来源。命令注入注明 `shell=True` 与拼接点。SSTI 写清模板字符串用户可控与探针。`SECRET_KEY`/`DEBUG` 类写清可达的 session 伪造/调试 RCE。区分 `eval`/`getattr` 沙箱逃逸链的可达前提。
