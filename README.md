# Spectre GFWList

从官方 GFWList 生成 Spectre 可订阅的纯文本代理规则。匹配到直连例外的请求使用 `DIRECT`，匹配到代理规则的请求使用 `PROXY`。其余请求由最后一行 `FINAL,DIRECT` 直连。

## 订阅

在 Spectre 的规则订阅界面添加以下 URL，保存后刷新订阅。请在使用该订阅的配置中设置 `PROXY` 对应的代理节点或策略组。

```text
https://raw.githubusercontent.com/RecklessPotcover/spectre-gfwlist/main/spectre-rules.txt
```

## 自动更新

GitHub Actions 每天北京时间 09:17（UTC 01:17，`17 1 * * *`）检查上游。也可以在仓库的 **Actions → Update Spectre rules → Run workflow** 选择 `main` 手动运行。首次推送工作流及后续修改工作流本身时，也会触发检查。GitHub 可能延后执行已排定的任务。

工作流先运行单元测试，再下载官方文件、解码并检查上游 AutoProxy 校验和，最后验证生成的订阅和状态文件。全部通过后，工作流会把规则、上游快照和状态一起提交到 `main`。即使清单内容未变，一次成功的检查也会更新 `status.json` 中的 `checked_at`。如果下载、解析或验证失败，工作流会报错并保留上一份已发布的快照。更新在 GitHub 托管运行器上执行。

| 文件 | 内容 |
| --- | --- |
| `spectre-rules.txt` | 可订阅的纯文本规则 |
| `upstream-list.txt` | 官方下载文件的原始字节，保留 Base64 编码 |
| `status.json` | 上游修改时间、最近成功检查时间（UTC）、上游 AutoProxy 校验和、原文件与订阅的 SHA-256、计数、跳过和近似转换的明细 |

## 转换规则与局限

- `||example.com^` 转为 `DOMAIN-SUFFIX,example.com`。没有 `^` 的域名锚定规则也转为域名后缀规则，其匹配限制在该域名及其子域名，舍弃原规则可能匹配的其他主机名。
- 只含主机名的 HTTP 或 HTTPS 起始锚定规则转为精确的 `DOMAIN`，可带末尾的 `/`。这保留了主机名范围，但 Spectre 域名规则会跨 URL 协议匹配。未锚定的裸域名也转为精确 `DOMAIN`，舍弃原规则的 URL 子串匹配。
- 对于带具体 URL 路径的规则、正则表达式、通配符、IP 地址、端口、修饰选项和单标签主机，转换器跳过原条目。被跳过的例外也可能影响部分请求的路由。每项跳过和近似转换都在 `status.json` 中记录原文、行号和原因。
- 可转换的 `@@` 例外规则先于代理规则。同一域名和匹配类型同时出现在两组时，保留直连版本。各组去重并按域名与类型稳定排序。

## 本地运行

使用 Python 3.9 或更新版本。转换器仅使用标准库。

```sh
python3 -m unittest discover -s tests -v
python3 convert.py
python3 convert.py --check
```

已保存官方快照时，可用 `python3 convert.py --input /path/to/gfwlist.txt` 重新生成。

## 来源与许可

规则数据唯一来源为官方 GFWList。本项目发布的 `spectre-rules.txt` 是由 `convert.py` 生成的修改版本，保留原始清单及其中的许可和来源声明。原始和转换后的 GFWList 规则按 GNU LGPL 2.1 发布。完整许可证见 [GFWLIST-LICENSE.txt](GFWLIST-LICENSE.txt)，上游资料见 [GFWList 仓库](https://github.com/gfwlist/gfwlist)及其 [官方清单](https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt)。
