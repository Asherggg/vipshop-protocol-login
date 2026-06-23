# 唯品会登录验证码纯协议方案记录

> 本文记录当前仓库的整体逆向思路、接口链路、代码结构和验证结论。文档已脱敏：不包含账号、密码、云码 token、真实 cookie、真实 ticket 或订单页 token。

## 1. 目标

目标是把唯品会 PC 登录页中的图片点选验证码、登录请求签名、二次风控判断链路做成本地纯协议实现：

- 不使用 Playwright、浏览器自动化作为业务步骤。
- Node.js 和 Python 都能独立发起 HTTP 请求。
- 验证码图片识别使用云码，token 通过环境变量传入。
- 支持导入本机 Microsoft Edge 的可信设备指纹 cookie，降低或避免触发手机二次验证。

目标登录入口：

```text
https://passport.vip.com/login?whereFrom=vipotd&src=https%3A%2F%2Fe.vip.com%2Fmain.html
```

## 2. 仓库结构

```text
.
├── README.md
├── docs/
│   └── overall-approach.md
├── nodejs/
│   └── main.js
└── python/
    ├── main.py
    └── requirements.txt
```

运行抓包、验证码图片、浏览器截图、真实 cookie 等放在本地 `captures/`，已由 `.gitignore` 排除，不上传到 GitHub。

## 3. 总体流程

完整链路如下：

```mermaid
flowchart TD
  A[GET 登录页初始化 cookie] --> B[POST passport /login/postLogin]
  B -->|errorCode=1101| C[读取 captchaFlowData]
  C --> D[POST captcha-pc /getURL]
  D --> E[GET captcha-pc /getImage 下载 qp/ap]
  E --> F[合并提示图和点选图]
  F --> G[云码识别坐标]
  G --> H[POST captcha-pc /check]
  H -->|返回 ticket| I[携带 captchaTicket 二次 postLogin]
  I -->|success| J[登录成功 redirectUrl]
  I -->|errorCode=1603| K[defend getWay]
  K --> L[VerifyBoundPhone 手机验证]
  A -. 可选 .-> M[导入 Edge 可信设备指纹 cookie]
  M -. 降低风控 .-> B
```

## 4. 登录接口 `/login/postLogin`

接口：

```text
POST https://passport.vip.com/login/postLogin
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
```

明文业务参数：

```json
{
  "loginName": "<username>",
  "password": "md5(<password>)",
  "remUser": 0,
  "whereFrom": "vipotd",
  "captchaId": "",
  "captchaTicket": "",
  "api_key": "70f71280d5d547b2a7bb370a529aeea1"
}
```

实际提交 body：

```text
api_key=70f71280d5d547b2a7bb370a529aeea1
pc_eversion=1
skey=3c5ad16dbc06cd16ae1fd3344d87f16b
pc_edata=<encrypted>
```

### 4.1 `pc_edata` 加密

`pc_edata` 是 AES-128-CBC + PKCS7：

```text
plain = urlencode(originData)
key   = md5("00e5358a4ddd6be5d5212c01b42c4967") as bytes
iv    = random 16 bytes
ct    = AES-128-CBC-PKCS7(plain, key, iv)
out   = base64(iv + ct)
```

Node 使用内置 `crypto`；Python 优先使用 `pycryptodome`，没有时回退调用本机 `openssl`。

### 4.2 Authorization 签名

登录接口使用 PC 签名：

```text
hash_input = sorted(params + query, exclude api_key).join("&")
hash_param = sha1(hash_input)
api = path + query
api_sign = sha1(api + hash_param + mars_sid + mars_cid + pc_sign_secret)
Authorization = "OAuth api_sign=" + api_sign
```

其中：

```text
pc_sign_secret = ea6f62dad8ee40638832f3bd125f1a37
```

注意：PC 登录签名中 cookie 拼接顺序是：

```text
mars_sid + mars_cid
```

## 5. 图片点选验证码链路

当第一次 `postLogin` 返回：

```json
{
  "result": "error",
  "errorCode": 1101,
  "data": {
    "captchaFlowData": {
      "captchaType": 7,
      "captchaId": "...",
      "templateId": "https://captcha.vipstatic.com/ckimg_inline-912b0b6a.js"
    }
  }
}
```

说明需要点选验证码。

### 5.1 获取图片 ID

接口：

```text
POST https://captcha-pc.vip.com/getURL
```

body：

```json
{
  "v": 1,
  "source": 0,
  "captchaId": "<captchaId>",
  "captchaType": 7,
  "data": {
    "type": ["browser", "screen", "mars", "bootstrap"],
    "browser": {"ua": "<ua>"},
    "screen": {"width": 1920, "height": 1243},
    "mars": {"cid": "<mars_cid>"},
    "bootstrap": {"version": "vsc-3025eccc.js"}
  },
  "templateId": "https://captcha.vipstatic.com/ckimg_inline-912b0b6a.js?v=<timestamp>",
  "language": ""
}
```

成功返回 `qp/ap/qh` 等图片信息。

### 5.2 下载验证码图片

接口：

```text
GET https://captcha-pc.vip.com/getImage?v=1&captchaType=7&imageId=<imageId>
```

其中：

- `qp` 是提示图。
- `ap` 是点选大图。
- `qh` 是提示图高度。

### 5.3 云码识别

脚本默认使用云码客服建议的唯品会双图模式：`type=30026`。

```text
POST https://api.jfbym.com/api/YmServer/customApi
```

提交 payload：

```json
{
  "token": "<YUNMA_TOKEN>",
  "type": "30026",
  "image": "<qp 提示图 base64>",
  "image2": "<ap 点选原图 base64>"
}
```

云码 token 不写入代码，运行时通过：

```bash
YUNMA_TOKEN='...' node nodejs/main.js ...
YUNMA_TOKEN='...' python3 python/main.py ...
```

`30026` 返回坐标按点选原图 `ap` 坐标直接使用，不再减 `qh`。

兼容旧方案：如果手工传 `--yunma-type 30009`，脚本会继续把 `qp + ap` 上下拼接成 `combined_*.png`，此时云码返回坐标是拼接图坐标，需要把 y 坐标减去 `qh`：

```text
real_y = yunma_y - qh
```

最终只取前三个点，展开成：

```json
["x1", "y1", "x2", "y2", "x3", "y3"]
```

### 5.4 验证验证码

接口：

```text
POST https://captcha-pc.vip.com/check
```

body 关键字段：

```json
{
  "v": 1,
  "source": 0,
  "captchaId": "<captchaId>",
  "captchaType": 7,
  "data": {
    "type": ["browser", "screen", "mars", "bootstrap"],
    "browser": {"ua": "<ua>"},
    "screen": {"width": 1920, "height": 1243},
    "mars": {"cid": "<mars_cid>"},
    "bootstrap": {"version": "vsc-3025eccc.js"},
    "points": ["x1", "y1", "x2", "y2", "x3", "y3"],
    "antiCacheTime": "<timestamp>"
  },
  "templateId": "<templateId>",
  "language": "",
  "_": "<random>"
}
```

成功返回：

```json
{
  "code": 0,
  "message": "SUCCESS",
  "data": {
    "ticket": "..."
  }
}
```

随后把 `captchaId + ticket` 填回 `postLogin` 的 `captchaId/captchaTicket`。

## 6. `1603` 与 defend 风控链路

不带可信设备指纹时，图片验证码通过后，二次 `postLogin` 可能返回：

```json
{
  "result": "error",
  "errorCode": 1603,
  "data": {
    "redirectUrl": "https://defend.vip.com/index/pc/?challengeId=...&sign=...&callback=..."
  }
}
```

这表示进入 `defend.vip.com` 二次验证。

### 6.1 getWay

接口：

```text
POST https://safe.vip.com/Challenge/v2/getWay
```

body：

```json
{
  "sign": "<redirectUrl.sign>",
  "challengeId": "<redirectUrl.challengeId>",
  "api_key": "8cec5243ade04ed3a02c5972bcda0d3f"
}
```

### 6.2 WAP 签名差异

`safe.vip.com` 使用 WAP 签名：

```text
wap_sign_secret = d97f3d38280d4c64a55c48a8f589907a
```

和 PC 登录接口不同，WAP 签名中的 cookie 拼接顺序是：

```text
mars_cid + mars_sid
```

这一点是 `getWay` 之前返回 `not authorized` 的关键原因。

### 6.3 手机验证码接口

如果 `getWay` 返回：

```json
[
  {"name": "VerifyBoundPhone", "desc": "通过绑定手机验证"}
]
```

则需要：

```text
POST https://safe.vip.com/Challenge/v2/getData
POST https://safe.vip.com/Challenge/v2/validate
```

提交短信码后，成功响应中会有 `challengeToken`，再回调：

```text
https://passport.vip.com/login/checkChallengeLogin?challengeId=...&challengeToken=...
```

脚本已支持：

```bash
--send-defend-code
--defend-code '123456'
```

## 7. 避免手机二次验证：导入 Edge 可信设备指纹

实测发现：同一账号在本机 Edge 浏览器中登录不会触发手机验证，但纯协议脚本只合成 `mars_cid/mars_sid` 时会触发 `1603`。

浏览器真实请求里还有多项设备可信度相关 cookie：

```text
vip_sec_fp_vvid
vip_sec_fp_smtoken
tfs_fp_token
vip_sec_fp_wtk
tfs_fp_timestamp
smidV2
.thumbcache_xxx
mars_cid
mars_sid
```

这些与：

```text
tfs-ktw.vip.com/deviceprofile/v1
tfs-ktw.vip.com/deviceprofile/v2
fp-pc.vip.com/web/report
```

以及 Mars / TFS 设备指纹 SDK 有关。

### 7.1 当前采用的可运行方案

当前代码实现的是：从本机 Microsoft Edge Cookie DB 中读取并解密 `vip.com` 相关可信指纹 cookie，然后导入纯协议请求。

运行：

```bash
YUNMA_TOKEN='...' \
node nodejs/main.js \
  -u '<username>' -p '<password>' \
  --edge-cookies
```

Python：

```bash
YUNMA_TOKEN='...' \
python3 python/main.py \
  -u '<username>' -p '<password>' \
  --edge-cookies
```

Mac 下 Edge cookie 解密使用：

- `~/Library/Application Support/Microsoft Edge/<Profile>/Cookies`
- macOS Keychain 中的 `Microsoft Edge Safe Storage`
- AES-128-CBC + PBKDF2-HMAC-SHA1

脚本只导入白名单 cookie，避免把账号登录态 cookie、真实用户信息、订单 token 等上传或写入代码。

### 7.2 实测结论

- 不带 `--edge-cookies`：图片点选验证码能过，但二次 `postLogin` 进入 `1603 -> VerifyBoundPhone`。
- 带 `--edge-cookies`：Node.js 和 Python 均成功二次 `postLogin`，返回 `result=success` 和业务 `redirectUrl`。

这说明触发手机验证的主要差异是设备可信度，而不是账号密码或图片验证码本身。

## 8. 当前脚本参数

### 8.1 Node.js

```bash
node nodejs/main.js -u '<username>' -p '<password>' [options]
```

常用参数：

```text
--stop-after-ticket      只跑到图片验证码 ticket
--manual-points          手工输入点选坐标，例如 132,62|68,61|199,62
--save-dir               保存验证码图片
--yunma-token            云码 token，也可用 YUNMA_TOKEN 环境变量
--yunma-type             云码识别类型，默认 30026；传 30009 可回退旧拼接图方案
--send-defend-code       发送/重发手机验证码
--defend-code            提交手机验证码
--edge-cookies           导入本机 Edge 设备指纹 cookie
--edge-profile           指定 Edge Profile
--cookie-string          手工导入 Cookie header
--cookie-file            从文件导入 Cookie header 或 JSON 对象
```

### 8.2 Python

```bash
python3 python/main.py -u '<username>' -p '<password>' [options]
```

参数与 Node.js 基本一致。

## 9. 安全与脱敏约定

以下内容不写入 GitHub：

- 账号
- 密码
- 云码 token
- 真实 cookie
- 真实验证码 ticket
- 真实订单页 token
- 抓包 JSON
- 验证码图片
- 浏览器截图

`.gitignore` 已排除：

```text
captures/
*.png
__pycache__/
node_modules/
```

## 10. 后续可继续优化

1. 继续逆向 TFS / deviceprofile 接口，争取不依赖 Edge cookie 导入，而是纯协议生成 `tfs_fp_token / vip_sec_fp_wtk`。
2. 加入长期 cookie jar，把首次可信登录后的设备指纹保存到本地私有文件，下次直接复用。
3. 引入 `curl_cffi` 或 `got-scraping` 模拟浏览器 TLS 指纹，降低风控差异。
4. 给 Node/Python 增加统一的 `--export-cookie-file`，便于在多机器之间迁移可信设备指纹。
