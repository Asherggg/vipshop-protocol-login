# 唯品会验证码登录纯协议链路

本目录放了两套本地实现：

- Node.js：`/Users/guo/Documents/唯品会/nodejs/main.js`，无第三方 npm 依赖。
- Python：`/Users/guo/Documents/唯品会/python/main.py`，优先使用 `pycryptodome`，没有时会回退调用本机 `openssl`。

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
6. 把提示图 + 点选图上下拼接，交给云码 `type=30009`，返回坐标后减去提示图高度 `qh`。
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

使用本机 Microsoft Edge 已有的可信设备指纹 cookie，降低/避免 `1603 VerifyBoundPhone`：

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

说明：图片点选验证码链路已通过；`VerifyBoundPhone` 主要由设备可信度触发。导入本机 Edge 的 `vip_sec_fp_* / tfs_fp_token / smidV2 / mars_*` 等可信指纹 cookie 后，当前账号可直接登录成功。验证码图片会保存在传入的 `--save-dir` 中，便于复核云码坐标。
