# 唯品会验证码登录纯协议链路

本目录放了两套本地实现：

- Node.js：`/Users/guo/Documents/唯品会/nodejs/main.js`，无第三方 npm 依赖。
- Python：`/Users/guo/Documents/唯品会/python/main.py`，优先使用 `pycryptodome`，没有时会回退调用本机 `openssl`。


## 推荐给他人使用的方式

如果把这个私有仓库发给其他人，推荐按下面方式使用。

### 1. 获取仓库

对方需要先有 GitHub 私有仓库访问权限，然后：

```bash
git clone https://github.com/Asherggg/vipshop-protocol-login.git
cd vipshop-protocol-login
```

### 2. 优先使用 Node.js 版本

Node 版本无 npm 第三方依赖，推荐优先使用。要求 Node.js 18+，当前验证环境为 Node.js 24。

```bash
YUNMA_TOKEN='你的云码token' \
node nodejs/main.js \
  -u '账号' -p '密码' \
  --edge-cookies
```

Node.js 版本会识别唯品会滑块验证码，并默认使用云码类型 `22222`；需要覆盖时可传 `--yunma-slider-type`。这项支持仅加在 Node.js 实现中。

如果只想确认图片验证码链路：

```bash
YUNMA_TOKEN='你的云码token' \
node nodejs/main.js \
  -u '账号' -p '密码' \
  --stop-after-ticket
```

### 3. Python 版本作为备用

Python 版本尽量使用标准库；AES 加密优先用 `pycryptodome`，没有时回退本机 `openssl`。

```bash
python3 -m pip install -r python/requirements.txt

YUNMA_TOKEN='你的云码token' \
python3 python/main.py \
  -u '账号' -p '密码' \
  --edge-cookies
```

### 4. 关于 Edge 设备指纹 cookie

Edge 里已有的唯品会设备可信/风控指纹 cookie，可用于降低或避免 `1603 -> VerifyBoundPhone` 手机二次验证。

注意：这里只应该复用设备指纹字段，仍然由 `nodejs/main.js` 使用账号密码和验证码 ticket 完成纯协议登录。不要复用完整登录态 cookie。

#### macOS：直接使用 `--edge-cookies`

`--edge-cookies` 会读取本机 Microsoft Edge 里的唯品会可信设备指纹 cookie。

适用条件：

- 使用者是在 macOS 上运行。
- 本机 Microsoft Edge 已访问过或登录过唯品会。
- Keychain 允许读取 `Microsoft Edge Safe Storage`。

#### Windows：导出 Edge 设备指纹 cookie 后用 `--cookie-file`

Windows 版 Edge 新版本使用 Chromium `v20` app-bound 加密，离线 DPAPI 解密不可直接复用。推荐让 Edge 自己通过 DevTools Protocol 读取 cookie，再过滤成“设备指纹-only”文件：

```powershell
# 1) 导出设备指纹 cookie。会临时关闭并重新打开 Edge，以便同一 Profile 开启 CDP。
node .\tools\export-edge-device-cookies.js `
  --close-existing-edge `
  --out .\captures\edge-device-cookies.json

# 2) 继续用 Node 纯协议登录。这里仍然传账号密码，不复用完整登录态。
$env:YUNMA_TOKEN="你的云码token"
node .\nodejs\main.js `
  -u "账号" -p "密码" `
  --cookie-file .\captures\edge-device-cookies.json
```

Windows 导出工具只保留这些设备/风控字段：

- `mars_pid` / `mars_cid` / `mars_sid` / `visit_id`
- `smidV2` / `.thumbcache_*`
- `vip_sec_fp_vvid` / `vip_sec_fp_smtoken` / `vip_sec_fp_wtk`
- `tfs_fp_token` / `tfs_fp_timestamp`
- `_jzqco` / `pg_session_no` / `vipshop_passport_src`

并显式排除完整登录态字段：

- `PASSPORT_ACCESS_TOKEN`
- `VipUID` / `VipRUID` / `VipRNAME` / `VipLID` / `VipDegree`
- `user_class` / `JSESSIONID` / `WXK_JSESSIONID`

如果不是同一台机器，或者没有 Edge，可以手工导入 cookie：

```bash
node nodejs/main.js \
  -u '账号' -p '密码' \
  --cookie-string 'mars_cid=...; mars_sid=...; tfs_fp_token=...; vip_sec_fp_wtk=...'
```

或放到文件：

```bash
node nodejs/main.js \
  -u '账号' -p '密码' \
  --cookie-file ./local-cookies.txt
```

`local-cookies.txt` 不要提交到 GitHub。

### 5. 不要写进仓库的内容

以下内容必须只通过环境变量、命令行或本地私有文件传入，不要提交：

- 账号
- 密码
- 云码 token
- 真实 cookie
- 验证码 ticket
- 登录后的 redirect token
- `captures/` 里的抓包和图片

### 6. 推荐交付话术

给别人时可以这样说明：

> 这个仓库是唯品会 PC 登录图片验证码的纯协议实现。优先用 `nodejs/main.js`。云码 token 用 `YUNMA_TOKEN` 环境变量传入。如果登录后触发手机二次验证，macOS 先尝试 `--edge-cookies`；Windows 先用 `tools/export-edge-device-cookies.js` 导出本机 Edge 设备指纹 cookie，再通过 `--cookie-file` 导入。不要把账号、密码、token、cookie 文件提交到仓库。

更完整的逆向思路见：[`docs/overall-approach.md`](docs/overall-approach.md)。

## 详细方案文档

整体思路、接口链路和验证结论见：[`docs/overall-approach.md`](docs/overall-approach.md)。

## 已还原链路

1. `GET https://passport.vip.com/login?...` 初始化 cookie。
2. `POST https://passport.vip.com/login/postLogin`
   - 明文参数：`loginName/password(md5)/remUser/whereFrom/captchaId/captchaTicket/api_key`
   - `pc_edata`：`AES-128-CBC(PKCS7)`；key 为 `md5(00e5358a4ddd6be5d5212c01b42c4967)`；输出为 `base64(iv + ciphertext)`。
   - `Authorization`：`OAuth api_sign=sha1(path + sha1(sorted_params_without_api_key) + mars_sid + mars_cid + signSecret)`。
3. 若返回 `errorCode=1101`，取 `data.captchaFlowData`。
4. `POST https://captcha-pc.vip.com/getURL` 获取 `qp/ap` 两张图 ID。
5. `GET https://captcha-pc.vip.com/getImage?...imageId=qp/ap` 下载提示图和点选图。
6. 默认把提示图 `qp` 作为 `image`、点选原图 `ap` 作为 `image2`，交给云码 `type=30026`；云码返回坐标直接按原图坐标提交。旧版 `type=30009` 仍可回退为上下拼接图，并把返回 y 坐标减去提示图高度 `qh`。
7. `POST https://captcha-pc.vip.com/check`，成功返回 `ticket`。
8. 带 `captchaId + captchaTicket` 再次请求 `postLogin`。
9. 若返回 `errorCode=1603`，继续纯协议请求 `https://safe.vip.com/Challenge/v2/getWay`，当前账号返回 `VerifyBoundPhone`，表示进入绑定手机二次验证。

## 运行

```bash
# Node.js
YUNMA_TOKEN='你的云码token' \
node /Users/guo/Documents/唯品会/nodejs/main.js \
  -u '手机号或用户名' -p '密码' \
  --save-dir /Users/guo/Documents/唯品会/captures/run-node

# Python
YUNMA_TOKEN='你的云码token' \
python3 /Users/guo/Documents/唯品会/python/main.py \
  -u '手机号或用户名' -p '密码' \
  --save-dir /Users/guo/Documents/唯品会/captures/run-py
```

使用本机 Microsoft Edge 已有的可信设备指纹 cookie，降低/避免 `1603 VerifyBoundPhone`。

macOS 可以直接使用 `--edge-cookies`：

```bash
# Node.js
YUNMA_TOKEN='你的云码token' \
node /Users/guo/Documents/唯品会/nodejs/main.js \
  -u '手机号或用户名' -p '密码' \
  --edge-cookies

# Python
YUNMA_TOKEN='你的云码token' \
python3 /Users/guo/Documents/唯品会/python/main.py \
  -u '手机号或用户名' -p '密码' \
  --edge-cookies
```

Windows 推荐先导出设备指纹-only cookie，再通过 `--cookie-file` 导入：

```powershell
node .\tools\export-edge-device-cookies.js `
  --close-existing-edge `
  --out .\captures\edge-device-cookies.json

$env:YUNMA_TOKEN="你的云码token"
node .\nodejs\main.js `
  -u "手机号或用户名" -p "密码" `
  --cookie-file .\captures\edge-device-cookies.json
```

也支持手工导入 cookie：

```bash
--cookie-string 'mars_cid=...; tfs_fp_token=...; vip_sec_fp_wtk=...'
--cookie-file /path/to/cookies.txt
```

只验证到验证码 ticket，不做第二次登录：

```bash
--stop-after-ticket
```

手工给坐标时可绕过云码：

```bash
--manual-points '132,62|68,61|199,62'
```

如果二次登录返回 `VerifyBoundPhone`，默认只打印 `getWay` 结果，不自动发短信。需要继续手机验证时：

```bash
# 发送/重发绑定手机验证码
--send-defend-code

# 收到短信后提交验证码并回调 passport checkChallengeLogin
--defend-code '123456'
```

## 本地验证结果

已用用户提供账号在纯协议下验证：

- 不带 Edge 指纹 cookie：Node/Python 均可通过图片点选验证码，但二次 `postLogin` 会返回 `errorCode=1603`，`getWay` 显示 `VerifyBoundPhone`。
- 带 `--edge-cookies`：Node/Python 均成功绕过 `1603`，二次 `postLogin` 返回 `result=success` 和订单页 `redirectUrl`。
- Windows 下使用 `tools/export-edge-device-cookies.js` 导出的 device-only cookie（不包含 `PASSPORT_ACCESS_TOKEN`、`VipUID` 等完整登录态字段）后，Node 纯协议登录成功绕过 `1603`，二次 `postLogin` 返回 `result=success`。

说明：图片点选验证码链路已通过；`VerifyBoundPhone` 主要由设备可信度触发。导入本机 Edge 的 `vip_sec_fp_* / tfs_fp_token / smidV2 / mars_*` 等可信指纹 cookie 后，当前账号可直接登录成功。验证码图片会保存在传入的 `--save-dir` 中，便于复核云码坐标。
