# AutoProxyCheck

并发检测 HTTP 代理出口 IP 与 Scamalytics 欺诈分值的小工具。  
Concurrently check HTTP proxy exit IPs and Scamalytics fraud scores.

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-2EA043?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)

---

## 特性 / Features

- **零第三方依赖 / Zero dependencies**：仅使用 Python 3.9+ 标准库，下载即用，无需 `pip install`。
- **真正并发隔离 / Thread-safe proxy isolation**：每个检测任务使用独立 `OpenerDirector`，修复旧版多线程共享全局代理的串线问题，支持自定义超时（默认 15s）。
- **多种代理格式 / Flexible proxy formats**：支持 `host:port:user:pass`、`host:port` 与 `http://user:pass@host:port`，自动转义密码中的特殊字符。
- **双模式运行 / Interactive & CLI modes**：无参数直接交互输入；支持 `-f` 批量读取文件、`-m` 设定最大分值（含边界，支持 `0` 分筛选）、`-o` 导出通过列表。

---

## 快速开始 / Quick Start

### 1. 获取脚本 / Download

```bash
git clone https://github.com/FengYLL/AutoProxyCheck.git
cd AutoProxyCheck
```

或仅下载单文件 / Or download the single script directly:

```bash
curl -fsSLO https://raw.githubusercontent.com/FengYLL/AutoProxyCheck/main/proxies.py
```

> 注：主脚本已从旧版 `prxoies.py` 规范更名为 `proxies.py`。

### 2. 交互模式 / Interactive Mode

```bash
python3 proxies.py
```

按提示逐行粘贴代理（空行结束），再输入允许的最大欺诈分数（`0-100`，含边界）。

### 3. 命令行批量模式 / Batch CLI Mode

```bash
python3 proxies.py -f proxies.txt -m 30 -w 10 -t 15 -o clean_proxies.txt
```

常用参数 / Options:

| Flag | Description | Default |
| --- | --- | --- |
| `-f, --file` | 代理列表文件（每行一条，`#` 开头为注释） | 交互输入 |
| `-m, --max-score` | 允许的最大欺诈分（含边界，`0-100`） | `50` |
| `-w, --workers` | 并发线程数 | `10` |
| `-t, --timeout` | 单次请求超时时间（秒） | `15.0` |
| `-o, --output` | 将通过筛选的代理写入文件 | 不导出 |
| `-v, --verbose` | 输出被过滤或连接失败的代理原因 | 关闭 |
| `--no-color` | 关闭终端着色输出 | 自动检测 |

---

## 示例 / Example

![AutoProxyCheck Example](e.g.jpg)

---

## 运行测试 / Run Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## License

[MIT](LICENSE)
