# GitHub Star 授权配置

侧栏的「Star 支持项目」使用 GitHub App device flow。用户确认后获取授权码，在默认浏览器登录 GitHub 并授权；本机服务随后只为 `wbw20000/gold-vm-manager` 提交 Star。只有 GitHub 返回成功才隐藏按钮。

## 当前配置与维护

本项目使用所有者 `wbw20000` 注册的 [Gold VM Project Star](https://github.com/apps/gold-vm-project-star)，已安装到 `gold-vm-manager` 仓库。公开 Client ID 已写入源码；普通用户只需登录并授权，无需自行注册或安装应用。

重新注册或迁移时使用以下配置：

1. 项目所有者在 [GitHub Apps 设置](https://github.com/settings/apps/new)注册 GitHub App，例如 `Gold VM Project Star`，主页填写项目 GitHub 地址。
2. 启用 **Device flow**，保留用户令牌过期设置。此流程不需要 callback、client secret、private key 或 webhook；关闭 webhook。
3. 仅授予 **Account permissions → Starring: Read and write** 以及 **Repository permissions → Metadata: Read-only**。不要申请 Contents、Administration 或其他权限。
4. 允许其他 GitHub 用户授权这个 App。项目所有者必须将它安装到 `gold-vm-manager` 仓库，选择 **Only select repositories**。仅注册而未安装时，带 `repository_id` 的令牌交换会返回 `installation_missing_access`；省略此参数也会在 Star 请求时被拒绝。
5. 把注册页的公开 **Client ID** 写入 `github_star.py` 的 `CLIENT_ID`，不是 App ID，也不是 Client secret。空值会明确返回「GitHub 授权暂未配置」，不会模拟成功。
6. 使用新的源码构建 App，并先正常停止旧控制器。原生包装器与本机控制器必须来自同一构建；旧控制器不提供 `/api/project-star`。
7. 用真实 GitHub 账号完成一次授权，核对仓库已 Star、按钮隐藏，并重启验证本机成功记录。测试代码中的授权响应是隔离夹具，不能代替这一步。

## 行为与数据

- 默认只查询本机状态，不联系 GitHub；明确点击「登录授权并 Star」才开始授权。
- 提醒按钮缓慢变色；等待授权时固定为蓝色。系统开启「减少动态效果」时关闭渐变动画。
- 取消、拒绝、过期或接口失败都不会写入成功记录；本机服务限制轮询频率并处理 GitHub 的 `slow_down`。
- GitHub device code、access token 和 refresh token 不进入前端、不写日志或磁盘。默认浏览器只打开固定的 GitHub 设备授权地址。
- 成功记录保存在当前 macOS 用户的私有 `~/Library/Application Support/GoldVMManager/github-star.json`，只含版本、固定仓库名和成功标记。它用于停止提醒，不持续查询 GitHub；之后在 GitHub 手动取消 Star 不会重新显示提醒。
- 不读取或复用开发者自己的 GitHub CLI、连接器或其他应用凭据。

本机接口均沿用管理器 Bearer 验证；POST 还要求精确的同源 Origin。GET `/api/project-star` 只读本机状态。POST `/api/project-star/start` 要求 `{"acknowledge_star":true}`；`poll` 和 `cancel` 要求当前 `flow_id`，不接受调用方指定仓库、URL 或 token。

参考：[GitHub App device flow](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app#using-the-device-flow-to-generate-a-user-access-token)、[Star 接口](https://docs.github.com/en/rest/activity/starring#star-a-repository-for-the-authenticated-user)。
