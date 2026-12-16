# 🧭 RouteBento

**给现有 Mihomo / OpenClash 规则做离线体检，改配置前先看哪些域名会改走。**
Offline policy inspection and regression checks for Mihomo. No networking, DNS, provider downloads, config writes or account access.

## 🥢 Try it / 快速试跑

需要 Python 3.10+。克隆仓库后，建议在自己的 Python 虚拟环境中安装。 / Clone the repository and install the CLI in a Python 3.10+ virtual environment.

```sh
git clone https://github.com/BuBuXSY/RouteBento.git
cd RouteBento
python -m pip install .
routebento check examples/before.yaml
routebento explain examples/before.yaml search.example api.finance.example --json
routebento verify examples/before.yaml search.example=Asia-Example api.finance.example=DIRECT --json
routebento diff examples/before.yaml examples/after.yaml search.example api.finance.example --require-known --json
```

最后一条会发现 `search.example` 从 `Asia-Example` 变成 `US-Example`，因为新加的较宽规则排在前面；`api.finance.example` 仍然是 `DIRECT`。案例全部是合成的；不要导入设备，也不用配置真实节点。也可运行 `python -m routebento`。

The example changes the search policy because a broader suffix is now evaluated first. The example finance route is unchanged. These are synthetic, non-deployable fixtures. The last command deliberately returns exit code `3` to signal that it found a policy change.

## 📋 What gets checked / 检查范围

- `check`：坏掉的策略、组成员和 provider 引用；组循环依赖；重复规则、提前出现的 `MATCH`、更宽域名后缀遮住后面的规则。报告里的序号从 1 开始，指配置里的数组位置，不是 YAML 文件行号。
- `explain`：对域名或 IP 查第一个可确定的静态命中。支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`MATCH`。直接写成 `PASS` 或 `PASS-RULE` 的规则不会被当作最终命中。
- `diff`：逐个比对指定目标的静态策略（不是对所有流量的证明）。同名策略组的成员、选择、延迟、出口变化不计为相同策略名的变化。目标若可能先匹配到无法离线判断的规则，会明确报 `undetermined`，不会用后面的候选当成结论。用于 CI 时可以加 `--require-known`。
- `verify`：用 `域名或IP=预期策略` 逐条验收，不需要旧配置。例如给金融域名断言 `DIRECT`；套用示例后把 `before.yaml` 换成 `after.yaml`，搜索规则那条会失败，金融规则那条仍通过。策略名区分大小写，有空格时给整条断言加引号。无法离线确定的结果不能通过验收。

`verify` is a CI gate for explicit routing expectations. It checks one or more `TARGET=POLICY` assertions against a single local config. It fails both on a definite mismatch and when it cannot prove a match (for example, an earlier remote rule set). A matched policy group is not proof of the actual egress IP or node.

V1 does not emulate rule providers, GEO/process/logical rules, DNS, sniffing, UDP fallback, live selection, or proxy-group routing. Outside rule mode it does not predict matches. Under Rule mode it reports the first supported static candidate, not a verified IP or country. A matching group could choose a different node at runtime. See [Mihomo routing](https://wiki.metacubex.one/en/config/rules/) and [preset outbounds](https://wiki.metacubex.one/en/config/proxies/built-in/). Loon is not supported in this version.

## 🔒 Private by design / 隐私

Reads local files only. Does not print raw rules, provider URLs, passwords, or server addresses; direct node labels are hidden unless requested. Explicit target domains and group labels are included, so keep reports local if those are sensitive. Do not commit full user configs. The first version rejects duplicate YAML keys and YAML merge keys (`<<`); simple bounded aliases are supported. Inputs must be regular YAML files up to 4 MiB.

Exit codes / 退出码：`0` checks passed / 检查通过；`1` structural errors / 结构错误；`2` invalid arguments or input / 无效参数或输入；`3` confirmed change in `diff` or mismatch in `verify` / 确认变更或与预期不符；`4` an unproven route in `verify` or with `--require-known` / 有路由无法确认。Codes 1 and 3 take precedence over 4 / 结构错误与已确认的不符优先。

## 🧪 Test

```sh
python -m unittest discover -v -s tests
```
