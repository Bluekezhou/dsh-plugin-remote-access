# 手机安装 DSH：在原网关端口启用 HTTPS

此功能从 0.3.0 起提供。手机仍需连接原有内网或 VPN；不开放公网，不更改 DSH 原生端口，也不缓存会话。网关只公开应用清单、四个图标和安装用 Service Worker；首页、API、WebSocket 仍需原有双因子登录。

## 第一次部署

Linux 需要 Python 3 和 OpenSSL。以运行 DSH 的系统账户在插件目录执行，用手机实际访问的网关私网 IP 代替示例值：

```bash
IP=172.21.80.197
STATE="${DSH_REMOTE_ACCESS_DIR:-$HOME/.dsh/remote-access}"   # 兼容旧变量 DSH_VPN_LOGIN_DIR
python3 tools/issue-mobile-cert.py "$IP" "$STATE"
openssl x509 -in "$STATE/https/mobile-ca.crt" -outform DER -out DSH-mobile-root.cer
```

签发工具拒绝覆盖已有目录。它只在内存中使用一次 CA 签名私钥；落盘的是公开根、服务端证书和仅 DSH 账户可读的服务端私钥。服务端证书有效期 365 天。若已备好证书，不要重复生成。已有机构 CA 的环境也可以在 DSH 进程设置 `DSH_REMOTE_ACCESS_TLS_CERT=/absolute/chain.pem` 和 `DSH_REMOTE_ACCESS_TLS_KEY=/absolute/key.pem`（兼容旧名 `DSH_VPN_TLS_CERT`/`DSH_VPN_TLS_KEY`），两项同时设置、优先于状态目录；证书要包含网关 IP SAN，密钥为无口令、属主正确、0600 的普通文件。

加载新版网关（若插件管理器提示需重启，请重启当前 DSH 服务）。启用 HTTPS 后，同一端口不再接受 HTTP。远程访问设置中显示的新地址及二维码应为 `https://IP:7892`；原 HTTP 浏览器登录不能替代重新登录。

## 在手机上安装

1. 只传公开的 `DSH-mobile-root.cer` 给自己的手机，用可信渠道传输，核对签发时显示的 SHA-256 指纹，不要分发服务端私钥。
2. Android 在系统设置搜索「安装 CA 证书」，选择 **CA 证书**。iOS 安装证书描述文件后，在「设置 → 通用 → 关于本机 → 证书信任设置」为该根启用完全信任。受管设备禁止导入 CA 时，请使用单位认可的证书方案。
3. 用 Chrome 或 Safari 打开同一 IP 和端口的 **HTTPS** 地址，确认无证书告警，完成密码和第二因子登录。Android：设置 → 通用设置 → 安装为应用，或浏览器菜单 → 安装应用。iOS：分享 → 添加到主屏幕 → 作为网页 App 打开（若提供）。
4. 从图标重新打开，确认仍能访问同一实例并实时收发。清除登录状态后应回到登录页，而不是读取旧会话。

## 运维验证

```bash
ORIGIN="https://$IP:7892"   # IPv6 使用 https://[地址]:7892
CA="$STATE/https/mobile-ca.crt"
curl --noproxy '*' --cacert "$CA" -sS -o /dev/null -w '%{http_code}\n' "$ORIGIN/"  # 303，去登录
curl --noproxy '*' --cacert "$CA" -fsS "$ORIGIN/manifest.webmanifest"
curl --noproxy '*' --cacert "$CA" -fsSI "$ORIGIN/icon-192.png"
openssl x509 -in "$STATE/https/cert.pem" -noout -enddate -checkip "$IP"
```

地址变化、到期前需在维护窗口换证：提前准备新根与匹配新 IP 的叶子证书，在手机信任新根，停网关后整体替换证书目录，重新启用并验收，最后移除旧根。要还原 HTTP，停网关并把整个 `https` 目录移到安全备份位置，同时清除两项环境变量再启动。证书不匹配或只配置了一项时，网关拒绝启动，不回落到 HTTP。
