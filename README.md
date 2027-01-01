# VPN Gate 日本住宅节点（自测轮换）

每 3 小时在 GitHub Actions 上自动实测一轮日本住宅节点，生成一份
可自动轮换的 OpenVPN 配置。实测方法与 usque 作者镜像一致：
先连 WARP，再经 WARP 连 VPN Gate 节点，建完整 OpenVPN 隧道后
在隧道内测 HTTPS 204 和下载速度，只保留真测通的节点。

## 下载

- **轮换配置**：[`JP-住宅轮换.ovpn`](JP-%E4%BD%8F%E5%AE%85%E8%BD%AE%E6%8D%A2.ovpn)
  （10–16 个实测节点写在一份配置里，按速度排序，连不上自动换下一个）
- **节点清单**：[`nodes.json`](nodes.json)（更新时间、实测方法、每个节点的耗时/速度/出口 IP）

## 导入 usque

1. 下载 `JP-住宅轮换.ovpn` 到电脑。
2. usque → **代理 → 链式代理**，来源选 **OpenVPN** → **导入文件**，选中这个文件 → 导入有效项。
3. 选中它点「应用」，即 WARP → 日本住宅节点链式出口。
4. 也可以在 **WARP 出口地区 → 指定节点** 里选它作辅助节点（纯 WARP 出口、只换国家）。

节点每 3 小时更新一次；用着不顺时重新下载最新版导入、替换旧的即可。
usque 限制：一份配置最多 16 个节点，只在 DNS/拨号/超时失败时轮换，
认证/证书错误会立即停止。

## 工作原理

- `probe.py`：抓 VPN Gate 官方目录 → 筛日本住宅 TCP 候选（40 个）→
  用 [wgcf](https://github.com/ViRb3/wgcf) 现场注册免费 WARP 账号 →
  [Mihomo](https://github.com/MetaCubeX/mihomo) 经 WARP 逐个建 OpenVPN
  隧道实测 → 精选最快的 16 个写回仓库。
- WARP 注册或握手失败时自动回退直连实测，并在 `nodes.json` 的
  `method` 字段如实标注（`warp->openvpn` 或 `direct`）。
- 测通少于 6 个时保留上一轮结果，不覆盖。
- 可选：在仓库 Secrets 里设置 `WARP_PROFILE`（wgcf-profile.conf 内容）
  可跳过现场注册；不设置则零维护。

节点为 VPN Gate 志愿者服务器，仅供合法用途；出口流量经志愿者节点，
请勿在上面处理敏感账号。
