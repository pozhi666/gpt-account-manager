# GPT 账号管理工具

> 单文件、零依赖、纯前端的 GPT 账号管理面板 —— 账号 / 密码 / 2FA 验证码 / Token 状态 / Plus 试用权益，一个页面全搞定。

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Single File](https://img.shields.io/badge/Single--File-HTML-orange)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-None-blue)

![预览](docs/preview.png)

## 特性

- **一键导入**：把 `邮箱----密码----2FA密钥----Token` 格式的 txt 直接拖进页面即可（也支持粘贴导入、Tab/空格/逗号分隔、只有邮箱+密码）
- **一键复制账号 / 密码 / 2FA 验证码**：点一下即复制
- **简版凭证一键复制**：每行「⚡ 简版」按钮复制 `邮箱----密码----Token`；工具栏「复制简版」把当前列表（含搜索 / 筛选结果）的全部账号按该格式一次复制，每行一条
- **实时 2FA 验证码**：内置纯 JS 实现的 TOTP（HMAC-SHA1），30 秒自动刷新 + 倒计时圆环，点击验证码即可复制
- **Token 在线状态检测**：批量调用 OpenAI 接口校验 Token 是否存活（只读），显示「在线可用 / 已失效 / 即将过期」
- **Plus 试用权益批量查询**：一键查出哪些账号有 Plus 免费试用资格，筛选栏可只看「有试用」；详情抽屉里展示活动名称、折扣、活动 ID
- **搜索 / 筛选 / 排序 / 导出 TXT**，按「可用 / 有试用 / 即将过期 / 已过期 / 已失效」快速过滤
- **浅色 / 深色主题**，桌面与手机浏览器自适应
- **本地优先**：所有账号数据只存在浏览器 `localStorage`，没有后端、没有埋点，不会上传到任何服务器

## 文件说明

| 文件 | 说明 |
| --- | --- |
| `GPT账号管理工具.html` | 主程序，双击即用（推荐 Chrome / Edge） |
| `启动Plus试用查询.bat` | Windows 下启动「Plus 试用查询」本地中转服务 |
| `plus_trial_helper.py` | 本地中转服务（Python 3 标准库，无第三方依赖） |
| `使用说明.txt` | 面向普通用户的文字使用说明 |

## 快速开始

1. 下载或 Clone 本仓库；
2. 双击 `GPT账号管理工具.html`；
3. 点「导入账号」选择你的 txt 文件，或直接把文件拖进页面（每行一个账号）：

```text
email@example.com----YourPassword----JBSWY3DPEHPK3PXP----eyJhbGciOi...
```

也可以只有 `邮箱----密码`，或 `邮箱----密码----2FA密钥`；2FA 密钥为 Base32 格式（支持带空格）。

### 使用「Plus 试用权益查询」

1. 电脑装有 Python 3 即可（无需安装任何第三方包）；
2. 双击 `启动Plus试用查询.bat`，保持弹出的小窗口开着；
3. 回到页面点顶栏「试用查询」，约 30 秒完成 40+ 账号查询；点开账号详情可查看活动名称、折扣力度、活动 ID 等。

> **原理**：ChatGPT 的账号权益接口（`accounts/check`）不允许本地网页跨域直连，所以由 `127.0.0.1:8765` 上的本机小服务转发。它只转发查询请求，不保存、不打印任何 Token；只读查询，不会领取或开通任何订阅。

## 界面预览

| 账号列表 | 账号详情 |
| --- | --- |
| ![列表](docs/preview.png) | ![详情](docs/preview-drawer.png) |

## 使用小贴士

- 数据保存在浏览器 `localStorage` 中：换浏览器、清理浏览器数据会丢失，重要数据请用「导出」备份；
- 「在线可用」= 已通过 OpenAI 服务器的 Token 校验；仅本地解析 JWT 未过期时显示为「Token 有效」；
- Plus 试用查询会顺带把已被吊销的 Token 同步标记为「已失效」。

## 免责声明

- 本项目仅供个人学习与自有账号管理使用，请勿用于任何违反 OpenAI 服务条款或所在地法律法规的用途；
- 工具调用的均为公开可访问的只读接口，若因官方调整导致功能失效，欢迎 Issue / PR。

## License

[MIT](LICENSE)