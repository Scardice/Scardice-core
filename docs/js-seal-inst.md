# 核心实例 `seal.inst`

`seal.inst` 是余烬当前骰子的核心实例。插件可以用它读取实例配置、查询当前会话以外的已知群组，或为管理工具修改核心设置。

只需要当前群信息时，用 `ctx.group`；只需要接入账号列表时，用 `seal.getEndPoints()`；配置插件自己的选项时，用 `seal.ext` 的配置接口。这些用法不需要解锁 `seal.inst`，见[海豹手册：API 列表](https://docs.sealdice.com/advanced/js_api_list.html)。

## 启用 `seal.inst`

1. 在 WebUI 打开 **综合设置 → 高级设置**。如果菜单未显示，连续点击页面顶部的 **Scardice** 八次。
2. 在 **JS 环境** 下打开 **暴露 seal.inst**，确认后点击 **保存设置**。
3. 若 JS 已启用，核心会自动重载 JS；否则，先在 **扩展功能 → JS 扩展** 启用 JS。

也可以停止核心，在实例目录的 `advanced.yaml`（默认 `data/default/advanced.yaml`）中设置 `exposeDangerousSealInst: true`，再启动核心。

开关默认关闭。它对当前骰子的所有 JS 插件生效，不能按插件授权。开启后插件可以改写核心运行状态，只在信任已启用的所有插件时开启。

## 快速验证

在 **扩展功能 → JS 扩展 → 控制台** 运行：

```js
const inst = seal.inst;
if (inst) {
  console.log(`实例：${inst.baseConfig.name}`);
  console.log(`指令前缀：${inst.commandPrefix.join(' ')}`);
} else {
  console.log('未暴露 seal.inst');
}
```

默认实例会显示 `实例：default`。开关关闭时，`seal.inst` 为 `undefined`；插件也可以用同样的判断，只停用依赖核心实例的功能。

## 常用 API

下表的 `inst` 指 `seal.inst`。全部成员见文末的[完整 API 列表](#完整-api-列表)。

| 属性或方法 | 类型或返回值 | 用途 |
|---|---|---|
| `inst.baseConfig.name` | `string` | 当前骰子的实例名 |
| `inst.commandPrefix` | `string[]` | 实例配置的指令前缀，例如 `.`、`。` |
| `inst.config.customReplyConfigEnable` | `boolean` | 自定义回复总开关 |
| `inst.advancedConfig.customReplyCooldown` | `number` | 自定义回复的全局冷却设置，单位为秒 |
| `inst.imSession.serviceAtNew.load(groupId)` | `[GroupInfo \| null, boolean]` | 按完整会话 ID 查找本地记录；第二项表示是否找到 |
| `inst.imSession.serviceAtNew.range(callback)` | `undefined` | 遍历本地会话记录。回调接收 `(id, group)`，返回 `true` 继续，返回 `false` 停止 |
| `inst.markModified()` | `undefined` | 将实例配置标记为待保存 |
| `inst.save(false)` | `undefined` | 执行一次手动保存，不只保存本次修改的字段；保存错误看核心日志 |

### 成员名称与返回值

- `seal.inst` 的字段支持 Go 原名、首字母小写名以及 `jsbind`、`json` 标签名。例如 `inst.ImSession` 和 `inst.imSession` 指向同一个对象。方法支持 Go 原名和首字母小写名，例如 `Save` 和 `save`。
- 通过字段访问的是运行中的对象，不是副本。方法返回的对象走普通 JS 绑定，不沿用 `seal.inst` 的字段别名。例如 `load()` 返回的 `group` 用 `group.groupId`、`group.groupName`、`group.logOn` 读取字段。
- 这是余烬对核心 Go 对象的映射，不是上游海豹的稳定 API。查找其他成员时，可以用 `Object.keys(inst)` 查看当前版本的成员名，再到 [`Dice` 结构体](../dice/dice.go)或成员对应的 Go 定义核对参数和副作用。

## 用法示例：查另一个群的日志状态

`load()` 只查当前骰子已有的会话记录，不会新建会话或向平台查询。群 ID 使用 `msg.groupId` 的格式，例如 `QQ-Group:123456789`，不是纯数字。记录存在不代表机器人仍在该群；`PG-` 开头的记录是私聊会话。

下面的插件注册 `.instgroup <群 ID>`，只允许骰主在私聊中查询。保存为 `inst-group-info.js`，在 **JS 扩展** 上传并重载，然后私聊骰子发送 `.instgroup QQ-Group:123456789`，将示例 ID 换成已知群的 ID。

```js
// ==UserScript==
// @name         示例：群日志状态
// @author       Scardice
// @version      1.0.0
// @description  在私聊中查询指定群的跑团日志状态
// ==/UserScript==

if (!seal.ext.find('inst-group-info')) {
  const ext = seal.ext.new('inst-group-info', 'Scardice', '1.0.0');
  const cmd = seal.ext.newCmdItemInfo();
  cmd.name = 'instgroup';
  cmd.help = 'instgroup <群 ID>：查询该群的跑团日志状态';

  cmd.solve = (ctx, msg, cmdArgs) => {
    let text;
    if (!ctx.isPrivate || ctx.privilegeLevel < 100) {
      text = '请由骰主在私聊中使用。';
    } else if (!seal.inst) {
      text = '请先在高级设置中启用 seal.inst。';
    } else {
      const groupId = cmdArgs.getArgN(1);
      if (!groupId) {
        const result = seal.ext.newCmdExecuteResult(true);
        result.showHelp = true;
        return result;
      }
      const [group, found] = seal.inst.imSession.serviceAtNew.load(groupId);
      text = found && group
        ? `${group.groupId}：跑团日志${group.logOn ? '已开启' : '未开启'}`
        : '当前骰子没有该群的记录。';
    }
    seal.replyToSender(ctx, msg, text);
    return seal.ext.newCmdExecuteResult(true);
  };

  ext.cmdMap['instgroup'] = cmd;
  seal.ext.register(ext);
}
```

群记录存在且启用了跑团日志时，回复 `QQ-Group:123456789：跑团日志已开启`。插件注册与指令参数的更多用法见[海豹手册：常见用法示例](https://docs.sealdice.com/advanced/js_example.html)。

## 用法示例：修改并保存自定义回复冷却时间

在测试骰子的 JS 控制台运行下列代码，把全局冷却改为 10 秒。下一次自定义回复的冷却判定会读取新值，不需要重载 JS。

```js
const inst = seal.inst;
inst.advancedConfig.customReplyCooldown = 10;
inst.markModified();
inst.save(false);
console.log(`自定义回复冷却：${inst.advancedConfig.customReplyCooldown} 秒`);
```

赋值修改内存，`markModified()` 配合 `save(false)` 将这个设置写入 `advanced.yaml`。其他字段可能只存在于内存，或需要对应的核心方法才能更新派生状态。直接赋值并保存不等同于在 WebUI 保存设置；例如启停或重载 JS 应在 WebUI 操作。

## 完整 API 列表

下表列出当前核心在 `seal.inst` 上暴露的全部直接成员，随后列出配置、会话、端点和群组对象的成员。每行的多个名字是同一成员的别名；名称区分大小写，例如 `dBOperator` 和 `uIEndpoint` 只将 Go 名的首字母改为小写。

签名使用 Go 类型：`string`、`bool` 和数字类型分别对应 JS 的字符串、布尔值和数字；`*T` 是 Go 对象指针，可为 `null`；`[]T` 是序列。没有返回值时得到 `undefined`；多个非 `error` 返回值按顺序组成 JS 数组。若方法末尾返回 `error`，出错时会抛出 JS 异常，成功时返回其余值。接收 Go 指针的方法需要对应类型的对象，不能把任意 JS 对象或实例的反射包装当作等价参数。

### 实例字段

以下字段直接从 `seal.inst` 读取。类型定义见 [`Dice`](../dice/dice.go)。

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `imSession`、`ImSession` | `*IMSession` | 当前 IM 会话对象，包含端点、群组会话和消息处理运行态 |
| `cmdMap`、`CmdMap` | `CmdMapCls` | 核心命令表，不含各扩展各自的命令表 |
| `extList`、`ExtList` | `[]*ExtInfo` | 已注册扩展列表；JS 扩展在其中由包装对象表示 |
| `extRegistry`、`ExtRegistry` | `*SyncMap[string,*ExtInfo]` | 扩展注册表，用于按名称或别名索引扩展 |
| `activeWithGraph`、`ActiveWithGraph` | `*SyncMap[string,[]string]` | 扩展的 `ActiveWith` 伴随激活关系 |
| `activeWithGraphMu`、`ActiveWithGraphMu` | `sync.RWMutex` | 保护扩展开关联动图的读写锁 |
| `extRegistryVersion`、`ExtRegistryVersion` | `int64` | 扩展注册表版本号，扩展变更时递增 |
| `rollParser`、`RollParser` | `*DiceRollParser` | 骰点表达式解析器实例 |
| `lastUpdatedTime`、`LastUpdatedTime` | `int64` | 最近一次标记为已修改的时间戳 |
| `textMap`、`TextMap` | `map[string]*weightedrand.Chooser[string,uint]` | 当前文本模板映射表 |
| `baseConfig`、`BaseConfig` | `BaseConfig` | 基础配置对象，包含实例名和数据目录等基础信息 |
| `dBOperator`、`DBOperator` | `engine.DatabaseOperator` | 核心数据库操作器 |
| `logger`、`Logger` | `*zap.SugaredLogger` | 核心日志记录器 |
| `logWriter`、`LogWriter` | `*logger.UIWriter` | 供 UI 使用的日志写入器 |
| `isDeckLoading`、`IsDeckLoading` | `bool` | 当前是否正在加载牌堆 |
| `deckList`、`DeckList` | `[]*DeckInfo` | 当前牌堆列表 |
| `commandPrefix`、`CommandPrefix` | `[]string` | 当前命令前缀列表，例如 .、。等，会影响命令解析入口 |
| `diceMasters`、`DiceMasters` | `[]string` | 骰主 ID 列表 |
| `masterUnlockCode`、`MasterUnlockCode` | `string` | 当前骰主解锁码；不应记录到插件日志 |
| `masterUnlockCodeTime`、`MasterUnlockCodeTime` | `int64` | 当前骰主解锁码的更新时间 |
| `customReplyConfig`、`CustomReplyConfig` | `[]*ReplyConfig` | 自定义回复配置列表 |
| `textMapRaw`、`TextMapRaw` | `TextTemplateWithWeightDict` | 原始文本模板配置 |
| `textMapHelpInfo`、`TextMapHelpInfo` | `TextTemplateWithHelpDict` | 自定义文案的帮助信息 |
| `textMapCompatible`、`TextMapCompatible` | `SyncMap[string,*SyncMap[string,TextItemCompatibleInfo]]` | 文本模板兼容层映射 |
| `configManager`、`ConfigManager` | `*ConfigManager` | 插件配置管理器 |
| `parent`、`Parent` | `*DiceManager` | 所属 DiceManager 实例 |
| `cocExtraRules`、`CocExtraRules` | `map[int]*CocRuleInfo` | COC 额外规则映射 |
| `cron`、`Cron` | `*cron.Cron` | 核心 cron 调度器 |
| `aliveNoticeEntry`、`AliveNoticeEntry` | `cron.EntryID` | 存活通知任务的 cron 条目 ID |
| `jsPrinter`、`JsPrinter` | `*PrinterFunc` | JS 控制台输出记录器 |
| `extLoopManager`、`ExtLoopManager` | `*JsLoopManager` | JS 事件循环管理器 |
| `jsScriptList`、`JsScriptList` | `[]*JsScriptInfo` | 当前加载的 JS 脚本元数据列表 |
| `jsScriptCron`、`JsScriptCron` | `*cron.Cron` | JS 脚本专用 cron 调度器 |
| `jsScriptCronLock`、`JsScriptCronLock` | `*sync.Mutex` | JS 脚本 cron 调度器的互斥锁 |
| `jsReloadLock`、`JsReloadLock` | `sync.Mutex` | JS 重载锁，用于避免并发重载 |
| `jsReloadProgress`、`JsReloadProgress` | `JsReloadProgressTracker` | JS 重载进度跟踪对象 |
| `jsBuiltinDigestSet`、`JsBuiltinDigestSet` | `map[string]bool` | 内置脚本摘要表，用于判断内置脚本是否被更新 |
| `jsLoadingScript`、`JsLoadingScript` | `*JsScriptInfo` | 当前正在加载的脚本元数据 |
| `jsCurrentPlugin`、`JsCurrentPlugin` | `*ExtInfo` | 正在进入核心回调的插件上下文，可为空 |
| `gameSystemMap`、`GameSystemMap` | `*SyncMap[string,*GameSystemTemplate]` | 游戏系统模板映射 |
| `runAfterLoaded`、`RunAfterLoaded` | `[]func()` | 核心加载完成后待执行的回调列表 |
| `uIEndpoint`、`UIEndpoint` | `*EndPointInfo` | UI 使用的端点信息 |
| `censorManager`、`CensorManager` | `*CensorManager` | 敏感词审查管理器 |
| `attrsManager`、`AttrsManager` | `*AttrsManager` | 属性管理器 |
| `config`、`Config` | `Config` | 核心配置对象，包含 JS 开关、邮件、日志、风控等大量运行配置 |
| `advancedConfig`、`AdvancedConfig` | `AdvancedConfig` | 高级配置对象，包含危险开关和跑团日志后端等高级设置 |
| `publicDice`、`PublicDice` | `*public_dice.PublicDiceClient` | 公骰客户端对象，用于与公骰服务端通信 |
| `publicDiceTimerId`、`PublicDiceTimerId` | `cron.EntryID` | 公骰心跳任务的 cron 条目 ID |
| `containerMode`、`ContainerMode` | `bool` | 当前是否处于容器模式 |
| `isAlreadyLoadConfig`、`IsAlreadyLoadConfig` | `bool` | 核心配置是否已完成加载 |
| `saveDatabaseInsertCheckMapFlag`、`SaveDatabaseInsertCheckMapFlag` | `sync.Once` | 数据库插入检查表的初始化标记 |
| `saveDatabaseInsertCheckMap`、`SaveDatabaseInsertCheckMap` | `*SyncMap[string,string]` | 数据库插入检查映射 |
| `storeManager`、`StoreManager` | `*StoreManager` | 扩展商店管理器 |
| `packageManager`、`PackageManager` | `*PackageManager` | 扩展包管理器 |
| `jsExtRegistry`、`JsExtRegistry` | `*SyncMap[string,*ExtInfo]` | JS 扩展真实注册表 |
| `extUpdateTime`、`ExtUpdateTime` | `int64` | 扩展变更时间戳，用于触发延迟更新 |
| `jsReloading`、`JsReloading` | `bool` | 当前是否正在重载 JS 扩展 |
| `dirtyGroups`、`DirtyGroups` | `*SyncMap[string,int64]` | 脏群组列表，用于保存优化 |

### 实例方法

以下方法直接在 `seal.inst` 上调用。启动、连接、持久化和调度方法属于核心管理接口，列在这里供对照，不等于普通插件需要调用它们。

#### 配置、随机数与初始化

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `init`、`Init` | `(operator engine.DatabaseOperator, uiWriter *logger.UIWriter) → 无` | 初始化核心实例，包括配置、扩展、调度器和各类管理器 |
| `markModified`、`MarkModified` | `() → 无` | 标记核心状态已修改，更新时间戳以触发后续保存 |
| `save`、`Save` | `(isAuto bool) → 无` | 保存当前待写入的数据；配置项写入前需标记为已修改 |
| `saveText`、`SaveText` | `() → 无` | 将文本模板配置落盘保存 |
| `generateTextMap`、`GenerateTextMap` | `() → 无` | 根据原始配置重建文本模板映射 |
| `activateDiceRandomMode`、`ActivateDiceRandomMode` | `() → error` | 按核心配置切换随机源 |
| `roll`、`Roll` | `(points int) → int` | 掷一个 `points` 面的骰子 |
| `roll64`、`Roll64` | `(points int64) → int64` | 使用 `int64` 面数掷一个骰子 |
| `randIntn`、`RandIntn` | `(n int) → int` | 返回 `0` 到 `n - 1` 的随机整数，要求 `n > 0` |
| `shuffle`、`Shuffle` | `(n int, swap func(int, int)) → 无` | 洗牌；回调负责交换索引 `i` 和 `j` 所在的元素 |

#### 扩展、规则模板与牌堆

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `registerBuiltinExt`、`RegisterBuiltinExt` | `() → 无` | 注册内置扩展 |
| `registerExtension`、`RegisterExtension` | `(extInfo *ExtInfo) → 无` | 向核心注册新的扩展对象，直接影响扩展系统 |
| `applyExtDefaultSettings`、`ApplyExtDefaultSettings` | `() → 无` | 应用扩展默认设置 |
| `extFind`、`ExtFind` | `(s string, fromJS bool) → *ExtInfo` | 按名称或别名查找；`fromJS` 影响返回 JS 扩展实体还是其核心包装对象 |
| `extFindAllByName`、`ExtFindAllByName` | `(name string) → []*ExtInfo` | 返回名称匹配的扩展列表 |
| `extFindByFullName`、`ExtFindByFullName` | `(author string, name string) → *ExtInfo` | 按作者和扩展名精确查找 |
| `extAliasToName`、`ExtAliasToName` | `(s string) → string` | 将扩展别名转换成主扩展名 |
| `extRemove`、`ExtRemove` | `(ei *ExtInfo) → bool` | 移除一个扩展 |
| `cocExtraRulesAdd`、`CocExtraRulesAdd` | `(ruleInfo *CocRuleInfo) → bool` | 添加一条 COC 额外规则 |
| `registerBuiltinSystemTemplate`、`RegisterBuiltinSystemTemplate` | `() → 无` | 注册内置游戏系统模板 |
| `gameSystemTemplateAdd`、`GameSystemTemplateAdd` | `(tmpl *GameSystemTemplate) → bool` | 添加一个游戏系统模板，已存在时不会覆盖 |
| `gameSystemTemplateAddEx`、`GameSystemTemplateAddEx` | `(tmpl *GameSystemTemplate, overwrite bool) → bool` | 添加或覆盖一个游戏系统模板 |
| `gameSystemTemplateReload`、`GameSystemTemplateReload` | `(templateDir string) → error` | 从模板目录重载游戏系统模板 |
| `gameSystemTemplateReloadFiles`、`GameSystemTemplateReloadFiles` | `(packageFiles []string) → error` | 恢复本地模板并加载指定的扩展包模板文件 |
| `deckCheckUpdate`、`DeckCheckUpdate` | `(deckInfo *DeckInfo) → (string, string, string, error)` | 检查牌堆更新；返回旧文本、新文本、临时文件路径 |
| `deckDownload`、`DeckDownload` | `(name string, ext string, url string, hash map[string]string) → error` | 下载牌堆或其更新文件 |
| `deckUpdate`、`DeckUpdate` | `(deckInfo *DeckInfo, tempFileName string) → error` | 应用某个牌堆更新文件 |
| `storeSetup`、`StoreSetup` | `() → 无` | 初始化扩展商店管理器 |
| `packageSetup`、`PackageSetup` | `() → 无` | 初始化扩展包管理器 |

#### JS 生命周期、进度与脚本管理

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `startStartupJsLoad`、`StartStartupJsLoad` | `() → 无` | 在启动阶段异步开始加载 JS 脚本 |
| `waitStartupJsLoaded`、`WaitStartupJsLoaded` | `() → 无` | 等待启动阶段的 JS 脚本加载完成 |
| `jsInit`、`JsInit` | `() → 无` | 初始化 JS 环境；从 WebUI 操作，不在 JS 回调内调用 |
| `jsShutdown`、`JsShutdown` | `() → 无` | 关闭 JS 环境；从 WebUI 操作，不在 JS 回调内调用 |
| `jsReload`、`JsReload` | `() → 无` | 重建 JS 环境并重载脚本；从 WebUI 操作，不在 JS 回调内调用 |
| `jsLoadScripts`、`JsLoadScripts` | `() → 无` | 扫描脚本目录并加载脚本元数据与脚本内容 |
| `jsLoadScriptRaw`、`JsLoadScriptRaw` | `(jsInfo *JsScriptInfo) → 无` | 加载并执行单个脚本文件 |
| `jsParseMeta`、`JsParseMeta` | `(s string, installTime time.Time, rawData []byte, builtin bool) → (*JsScriptInfo, error)` | 解析脚本文件的元数据头和签名信息 |
| `jsCheckUpdate`、`JsCheckUpdate` | `(jsScriptInfo *JsScriptInfo) → (string, string, string, error)` | 检查插件更新；返回旧文本、新文本、临时文件路径 |
| `jsUpdate`、`JsUpdate` | `(jsScriptInfo *JsScriptInfo, tempFileName string) → error` | 应用某个 JS 脚本的更新文件 |
| `jsDownload`、`JsDownload` | `(name string, url string, hash map[string]string) → error` | 下载 JS 脚本或其更新文件 |
| `jsExtSettingVacuum`、`JsExtSettingVacuum` | `() → 无` | 已弃用：清理已删除脚本的配置 |
| `beginJsReloadProgress`、`BeginJsReloadProgress` | `(message string) → 无` | 开始记录一次 JS 重载的进度 |
| `updateJsReloadProgress`、`UpdateJsReloadProgress` | `(stage string, message string, current int, total int, percentage int, scriptName string) → 无` | 更新重载阶段、进度和当前脚本 |
| `finishJsReloadProgress`、`FinishJsReloadProgress` | `(message string) → 无` | 将本次 JS 重载标记为完成 |
| `failJsReloadProgress`、`FailJsReloadProgress` | `(message string) → 无` | 将本次 JS 重载标记为失败 |
| `jsReloadProgressSnapshot`、`JsReloadProgressSnapshot` | `() → JsReloadProgress` | 读取重载进度快照 |

#### 权限、审查和通知

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `isMaster`、`IsMaster` | `(uid string) → bool` | 检查某个统一 ID 是否属于骰主 |
| `masterCheck`、`MasterCheck` | `(gid string, uid string) → bool` | 检查指定群 ID 或用户 ID 是否有骰主权限 |
| `masterAdd`、`MasterAdd` | `(uid string) → 无` | 添加一个骰主条目 |
| `masterRemove`、`MasterRemove` | `(uid string) → bool` | 从骰主列表中移除一项 |
| `masterRefresh`、`MasterRefresh` | `() → 无` | 整理骰主列表并去重 |
| `unlockCodeUpdate`、`UnlockCodeUpdate` | `(force bool) → 无` | 刷新或生成骰主解锁码 |
| `unlockCodeVerify`、`UnlockCodeVerify` | `(code string) → bool` | 校验给定解锁码是否有效 |
| `getBanList`、`GetBanList` | `() → []*BanListInfoItem` | 获取当前黑名单/信任列表 |
| `newCensorManager`、`NewCensorManager` | `() → 无` | 初始化敏感词审查管理器 |
| `censorMsg`、`CensorMsg` | `(mctx *MsgContext, msg *Message, checkContent string, sendContent string) → (bool, []string, bool, string)` | 返回命中状态、命中词、是否中止、替换文本 |
| `applyAliveNotice`、`ApplyAliveNotice` | `() → 无` | 重建并应用存活通知定时任务 |
| `resetQuitInactiveCron`、`ResetQuitInactiveCron` | `() → 无` | 重建退群判定的定时任务 |
| `noticeForEveryEndpoint`、`NoticeForEveryEndpoint` | `(txt string, allowCrossPlatform bool, noticeTypes ...NoticeType) → 无` | 向各端点发送通知消息 |
| `canSendMail`、`CanSendMail` | `() → bool` | 检查邮件配置是否完整可用 |
| `sendMail`、`SendMail` | `(body string, m MailCode, noticeTypes ...NoticeType) → error` | 按当前邮件配置发送通知邮件 |
| `sendMailRow`、`SendMailRow` | `(subject string, to []string, content string, attachments []string) → 无` | 直接发送邮件，可指定主题、收件人、正文和附件 |
| `publicDiceSetup`、`PublicDiceSetup` | `() → 无` | 初始化公骰客户端并完成注册、端点刷新与心跳配置 |
| `publicDiceSetupTick`、`PublicDiceSetupTick` | `() → 无` | 重建公骰心跳定时更新 |
| `publicDiceInfoRegister`、`PublicDiceInfoRegister` | `() → bool` | 向公骰服务注册或更新公骰信息 |
| `publicDiceEndpointRefresh`、`PublicDiceEndpointRefresh` | `() → 无` | 向公骰服务刷新端点在线信息 |
| `getDiceDataPath`、`GetDiceDataPath` | `(name string) → string` | 返回核心数据目录下指定名称对应的路径 |
| `getExtDataDir`、`GetExtDataDir` | `(extName string) → string` | 返回指定扩展的数据目录路径，并在必要时创建目录 |
| `getExtConfigFilePath`、`GetExtConfigFilePath` | `(extName string, filename string) → string` | 返回指定扩展配置文件的完整路径 |

### 基础配置 `inst.baseConfig`

这些成员同样可经 `inst.config.baseConfig` 访问。除了 `name`（在 `Config` 中与公骰名称同名，未展开），下表字段也可直接在 `inst.config` 上读取。类型定义见 [`BaseConfig` 与 `Config`](../dice/dice_config.go)。

| 成员名 | Go 类型或签名 |
|---|---|
| `commandCompatibleMode`、`CommandCompatibleMode` | `bool` |
| `lastSavedTime`、`LastSavedTime` | `*time.Time` |
| `noticeIDs`、`noticeIds`、`NoticeIDs` | `[]string` |
| `onlyLogCommandInGroup`、`OnlyLogCommandInGroup` | `bool` |
| `onlyLogCommandInPrivate`、`OnlyLogCommandInPrivate` | `bool` |
| `versionCode`、`VersionCode` | `int` |
| `messageDelayRangeStart`、`MessageDelayRangeStart` | `float64` |
| `messageDelayRangeEnd`、`MessageDelayRangeEnd` | `float64` |
| `workInQQChannel`、`WorkInQQChannel` | `bool` |
| `qQChannelAutoOn`、`QQChannelAutoOn` | `bool` |
| `qQChannelLogMessage`、`QQChannelLogMessage` | `bool` |
| `qQEnablePoke`、`QQEnablePoke` | `bool` |
| `textCmdTrustOnly`、`TextCmdTrustOnly` | `bool` |
| `ignoreUnaddressedBotCmd`、`IgnoreUnaddressedBotCmd` | `bool` |
| `uILogLimit`、`UILogLimit` | `int64` |
| `friendAddComment`、`FriendAddComment` | `string` |
| `customReplyConfigEnable`、`CustomReplyConfigEnable` | `bool` |
| `autoReloginEnable`、`AutoReloginEnable` | `bool` |
| `refuseGroupInvite`、`RefuseGroupInvite` | `bool` |
| `upgradeWindowID`、`UpgradeWindowID` | `string` |
| `upgradeEndpointID`、`UpgradeEndpointID` | `string` |
| `botExtFreeSwitch`、`BotExtFreeSwitch` | `bool` |
| `botExitWithoutAt`、`BotExitWithoutAt` | `bool` |
| `trustOnlyMode`、`TrustOnlyMode` | `bool` |
| `aliveNoticeEnable`、`AliveNoticeEnable` | `bool` |
| `aliveNoticeValue`、`AliveNoticeValue` | `string` |
| `replyDebugMode`、`ReplyDebugMode` | `bool` |
| `playerNameWrapEnable`、`PlayerNameWrapEnable` | `bool` |
| `diceRandomMode`、`DiceRandomMode` | `string` |
| `vMVersionForReply`、`VMVersionForReply` | `string` |
| `vMVersionForDeck`、`VMVersionForDeck` | `string` |
| `vMVersionForCustomText`、`VMVersionForCustomText` | `string` |
| `vMVersionForMsg`、`VMVersionForMsg` | `string` |
| `name`、`Name` | `string` |
| `dataDir`、`DataDir` | `string` |

### 核心配置 `inst.config`

下表列出除上表已覆盖的基础配置外的全部成员。配置节本身也是对象，例如 `inst.config.mailConfig`。同一配置节内的别名可能和展开后的别名不同；例如 `inst.config.quitInactiveThreshold` 和 `inst.config.quitInactiveConfig.quitInactiveThreshold` 均为 Go `time.Duration`，天数则用 `quitInactiveThresholdDays`。`inst.config.publicDiceConfig.name` 是公骰名称。

| 成员名 | Go 类型或签名 |
|---|---|
| `configVersion`、`ConfigVersion` | `int` |
| `baseConfig`、`BaseConfig` | `BaseConfig` |
| `rateLimitConfig`、`RateLimitConfig` | `RateLimitConfig` |
| `rateLimitEnabled`、`RateLimitEnabled` | `bool` |
| `personalReplenishRateStr`、`personalReplenishRate`、`PersonalReplenishRateStr` | `string` |
| `PersonalReplenishRate` | `rate.Limit` |
| `groupReplenishRateStr`、`groupReplenishRate`、`GroupReplenishRateStr` | `string` |
| `GroupReplenishRate` | `rate.Limit` |
| `personalBurst`、`PersonalBurst` | `int64` |
| `groupBurst`、`GroupBurst` | `int64` |
| `spamSameCommandWindowSec`、`SpamSameCommandWindowSec` | `int64` |
| `spamRecoveryMultiplierMax`、`SpamRecoveryMultiplierMax` | `int64` |
| `quitInactiveConfig`、`QuitInactiveConfig` | `QuitInactiveConfig` |
| `quitInactiveThreshold`、`QuitInactiveThreshold` | `time.Duration` |
| `quitInactiveThresholdDays`、`QuitInactiveThresholdDays` | `float64` |
| `quitInactiveNoticeSummaryMode`、`QuitInactiveNoticeSummaryMode` | `bool` |
| `quitInactiveBatchSize`、`QuitInactiveBatchSize` | `int64` |
| `quitInactiveBatchWait`、`QuitInactiveBatchWait` | `int64` |
| `extConfig`、`ExtConfig` | `ExtConfig` |
| `defaultCocRuleIndex`、`DefaultCocRuleIndex` | `int64` |
| `maxExecuteTime`、`MaxExecuteTime` | `int64` |
| `maxCocCardGen`、`MaxCocCardGen` | `int64` |
| `cocCardMergeForward`、`CocCardMergeForward` | `bool` |
| `extDefaultSettings`、`ExtDefaultSettings` | `[]*ExtDefaultSettingItem` |
| `banConfig`、`BanConfig` | `BanConfig` |
| `banList`、`BanList` | `*BanListInfo` |
| `jsConfig`、`JsConfig` | `JsConfig` |
| `jsEnable`、`JsEnable` | `bool` |
| `disabledJsScripts`、`DisabledJsScripts` | `map[string]bool` |
| `storyLogConfig`、`StoryLogConfig` | `StoryLogConfig` |
| `logSizeNoticeEnable`、`LogSizeNoticeEnable` | `bool` |
| `logSizeNoticeCount`、`LogSizeNoticeCount` | `int` |
| `mailConfig`、`MailConfig` | `MailConfig` |
| `mailEnable`、`MailEnable` | `bool` |
| `mailFrom`、`MailFrom` | `string` |
| `mailPassword`、`MailPassword` | `string` |
| `mailSMTP`、`mailSmtp`、`MailSMTP` | `string` |
| `newsConfig`、`NewsConfig` | `NewsConfig` |
| `newsMark`、`NewsMark` | `string` |
| `censorConfig`、`CensorConfig` | `CensorConfig` |
| `enableCensor`、`EnableCensor` | `bool` |
| `censorMode`、`CensorMode` | `CensorMode` |
| `censorThresholds`、`CensorThresholds` | `map[censor.Level]int` |
| `censorHandlers`、`CensorHandlers` | `map[censor.Level]uint8` |
| `censorScores`、`CensorScores` | `map[censor.Level]int` |
| `censorCaseSensitive`、`CensorCaseSensitive` | `bool` |
| `censorMatchPinyin`、`CensorMatchPinyin` | `bool` |
| `censorFilterRegexStr`、`CensorFilterRegexStr` | `string` |
| `publicDiceConfig`、`PublicDiceConfig` | `PublicDiceConfig` |
| `enable`、`publicDiceEnable`、`Enable` | `bool` |
| `iD`、`publicDiceId`、`ID` | `string` |
| `brief`、`publicDiceBrief`、`Brief` | `string` |
| `note`、`publicDiceNote`、`Note` | `string` |
| `avatar`、`publicDiceAvatar`、`Avatar` | `string` |
| `storeConfig`、`StoreConfig` | `StoreConfig` |
| `backendUrls`、`BackendUrls` | `[]string` |
| `disabledBackendUrls`、`DisabledBackendUrls` | `[]string` |
| `dirtyConfig`、`DirtyConfig` | `DirtyConfig` |
| `deckList`、`DeckList` | `[]*DeckInfo` |
| `commandPrefix`、`CommandPrefix` | `[]string` |
| `diceMasters`、`DiceMasters` | `[]string` |
| `loadYamlConfig`、`LoadYamlConfig` | `(data []byte) → error` |

### 高级配置 `inst.advancedConfig`

类型定义见 [`AdvancedConfig`](../dice/dice_advanced_config.go)。

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `show`、`Show` | `bool` | 是否显示高级设置页 |
| `enable`、`Enable` | `bool` | 是否启用高级设置；不决定 `seal.inst` 是否暴露 |
| `storyLogBackendUrl`、`StoryLogBackendUrl` | `string` | 跑团日志上传后端地址 |
| `storyLogApiVersion`、`StoryLogApiVersion` | `string` | 跑团日志后端 API 版本 |
| `storyLogBackendToken`、`StoryLogBackendToken` | `string` | 跑团日志后端凭据；不应记录到插件日志 |
| `customReplyCooldown`、`CustomReplyCooldown` | `float64` | 自定义回复冷却，单位为秒 |
| `exposeDangerousSealInst`、`ExposeDangerousSealInst` | `bool` | JS 环境构建时是否暴露核心实例 |
| `allowFilesystemUnrestrictedAccess`、`AllowFilesystemUnrestrictedAccess` | `bool` | JS `fs` 的独立访问开关 |

### 会话 `inst.imSession`

类型定义见 [`IMSession`](../dice/im_session.go)。

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `parent`、`Parent` | `*Dice` | 所属骰子，同 `seal.inst` |
| `endPoints`、`EndPoints` | `[]*EndPointInfo` | 实例的接入端点列表 |
| `serviceAtNew`、`servicesAt`、`ServiceAtNew` | `*SyncMap[string,*GroupInfo]` | 本地会话记录表（含私聊记录） |
| `pendingQuits`、`PendingQuits` | `*SyncMap[string,*PendingQuitInfo]` | 待退群记录表 |
| `consumePendingQuit`、`ConsumePendingQuit` | `(groupID string, endpointID string) → *PendingQuitInfo` | 取出并删除指定群和端点的待退群记录 |
| `endPointsSnapshot`、`EndPointsSnapshot` | `() → []EndPointDisplaySnapshot` | 读取当前端点展示快照；返回对象未标记 `jsbind` 展示字段，插件列端点宜用 `seal.getEndPoints()` |
| `execute`、`Execute` | `(ep *EndPointInfo, msg *Message, runInSync bool) → 无` | 分发一条消息；`runInSync` 控制命令是否同步执行 |
| `executeNew`、`ExecuteNew` | `(ep *EndPointInfo, msg *Message) → 无` | 分发消息段入口的消息 |
| `getEpByPlatform`、`GetEpByPlatform` | `(p string) → *EndPointInfo` | 取第一个已启用且平台匹配的端点，找不到时为 `null` |
| `longTimeQuitInactiveGroupReborn`、`LongTimeQuitInactiveGroupReborn` | `(threshold time.Time, groupsPerRound int) → 无` | 执行退不活跃群处理 |
| `markPendingQuit`、`MarkPendingQuit` | `(groupID string, endpointID string, origin string, ttl time.Duration) → 无` | 标记指定群与端点的待退群记录 |
| `onGroupJoined`、`OnGroupJoined` | `(ctx *MsgContext, msg *Message) → 无` | 处理骰子入群事件 |
| `onGroupLeave`、`OnGroupLeave` | `(ctx *MsgContext, event *events.GroupLeaveEvent) → 无` | 分发离群事件 |
| `onGroupMemberJoined`、`OnGroupMemberJoined` | `(ctx *MsgContext, msg *Message) → 无` | 处理成员入群事件 |
| `onMessageDeleted`、`OnMessageDeleted` | `(mctx *MsgContext, msg *Message) → 无` | 分发消息撤回事件 |
| `onMessageEdit`、`OnMessageEdit` | `(ctx *MsgContext, msg *Message) → 无` | 分发消息编辑事件 |
| `onMessageSend`、`OnMessageSend` | `(ctx *MsgContext, msg *Message, flag string) → 无` | 分发发送完成通知，不用于发消息 |
| `onPoke`、`OnPoke` | `(ctx *MsgContext, event *events.PokeEvent) → 无` | 分发戳一戳事件 |
| `preTriggerCommand`、`PreTriggerCommand` | `(mctx *MsgContext, msg *Message, cmdArgs *CmdArgs) → 无` | 执行命令触发前的上下文处理 |
| `refreshEndPointsSnapshot`、`RefreshEndPointsSnapshot` | `() → 无` | 刷新端点列表快照 |
| `resolveLiveEndpoint`、`ResolveLiveEndpoint` | `(ep *EndPointInfo) → (*EndPointInfo, error)` | 解析当前仍挂在会话中的实际端点 |

### 会话记录表 `inst.imSession.serviceAtNew`

记录表是 [`SyncMap[string, *GroupInfo]`](../utils/syncmap.go)，不是 JS 的 `Map`。这组方法也用于其他 `SyncMap` 字段；键和值的类型随声明变化。

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `delete`、`Delete` | `(key string) → 无` | 删除键 |
| `exists`、`Exists` | `(key string) → bool` | 判断键是否存在 |
| `len`、`Len` | `() → int` | 遍历并计数 |
| `load`、`Load` | `(key string) → (*GroupInfo, bool)` | 查询键，返回值及是否找到 |
| `loadAndDelete`、`LoadAndDelete` | `(key string) → (*GroupInfo, bool)` | 删除键并返回旧值及是否找到 |
| `loadOrStore`、`LoadOrStore` | `(key string, value *GroupInfo) → (*GroupInfo, bool)` | 若不存在则写入；第二项表示是否读到了原值 |
| `marshalJSON`、`MarshalJSON` | `() → ([]byte, error)` | 序列化整张表 |
| `range`、`Range` | `(callback func(string, *GroupInfo) bool) → 无` | 遍历条目，回调返回 `false` 停止 |
| `store`、`Store` | `(key string, value *GroupInfo) → 无` | 覆盖指定键 |
| `unmarshalJSON`、`UnmarshalJSON` | `(data []byte) → error` | 从 JSON 写入条目，不清空已有键 |

### 端点 `inst.imSession.endPoints[i]`

下表适用于从实例的字段逐级读到的端点。`seal.getEndPoints()` 和 `inst.imSession.getEpByPlatform()` 返回的端点使用普通 JS 绑定：字段只保留 `jsbind` 名，方法使用首字母小写名。

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `endPointInfoBase`、`baseInfo`、`EndPointInfoBase` | `EndPointInfoBase` | 端点基础字段对象 |
| `iD`、`id`、`ID` | `string` | 端点 UUID |
| `nickname`、`Nickname` | `string` | 端点昵称 |
| `state`、`State` | `EndpointState` | 连接状态：`0` 断开、`1` 已连接、`2` 连接中、`3` 连接失败 |
| `userID`、`userId`、`UserID` | `string` | 机器人的统一用户 ID |
| `groupNum`、`GroupNum` | `int64` | 端点记录的群数 |
| `cmdExecutedNum`、`CmdExecutedNum` | `int64` | 累计执行命令数 |
| `cmdExecutedLastTime`、`CmdExecutedLastTime` | `int64` | 最近执行命令的时间戳 |
| `onlineTotalTime`、`OnlineTotalTime` | `int64` | 累计在线时长 |
| `platform`、`Platform` | `string` | 接入平台 |
| `relWorkDir`、`RelWorkDir` | `string` | 相对工作目录 |
| `enable`、`Enable` | `bool` | 端点是否启用 |
| `protocolType`、`ProtocolType` | `string` | 接入协议 |
| `isPublic`、`IsPublic` | `bool` | 是否在公骰列表公开 |
| `session`、`Session` | `*IMSession` | 所属会话 |
| `adapter`、`Adapter` | `PlatformAdapter` | 实际平台适配器，成员取决于接入方式 |
| `adapterSetup`、`AdapterSetup` | `() → 无` | 初始化端点的适配器 |
| `bindRuntime`、`BindRuntime` | `(session *IMSession) → 无` | 绑定所属会话和适配器运行时 |
| `refreshGroupNum`、`RefreshGroupNum` | `() → 无` | 重新统计端点的群数 |
| `setEnable`、`SetEnable` | `(d *Dice, enable bool) → 无` | 调用适配器启停端点 |
| `statsDump`、`StatsDump` | `(d *Dice) → 无` | 保存端点统计 |
| `statsRestore`、`StatsRestore` | `(d *Dice) → 无` | 从数据库恢复端点统计 |
| `triggerCommand`、`TriggerCommand` | `(mctx *MsgContext, msg *Message, cmdArgs *CmdArgs) → bool` | 在端点上触发命令 |
| `unmarshalYAML`、`UnmarshalYAML` | `(value *yaml.Node) → error` | 从 YAML 加载端点数据 |

### 会话记录返回的 `GroupInfo`

`serviceAtNew.load()` 的第一个返回值、`serviceAtNew.range()` 回调的第二个参数，都使用普通 JS 绑定。下表只列该绑定实际提供的名字；例如 `group.system` 不在这个返回对象的字段里。

| 成员名 | Go 类型或签名 | 用途 |
|---|---|---|
| `active` | `bool` | 群组总体启用状态，不等于某个端点在群内启用 |
| `groupId` | `string` | 完整群 ID |
| `guildId` | `string` | 频道平台的服务器 ID |
| `channelId` | `string` | 频道 ID |
| `groupName` | `string` | 已记录的群名称 |
| `cocRuleIndex` | `int` | CoC 房规索引 |
| `logCurName` | `string` | 当前跑团日志名称 |
| `logOn` | `bool` | 跑团日志是否开启 |
| `recentDiceSendTime` | `int64` | 骰子最近发言时间 |
| `showGroupWelcome` | `bool` | 是否发送入群欢迎语 |
| `groupWelcomeMessage` | `string` | 入群欢迎语 |
| `enteredTime` | `int64` | 入群时间 |
| `inviteUserId` | `string` | 邀请人统一 ID |
| `addToInactivated` | `(name string) → 无` | 记录扩展未激活状态 |
| `clearLogState` | `() → 无` | 清空当前日志状态 |
| `extActivateBatch` | `(extInfos []*ExtInfo, isFirstTimeLoad map[string]bool) → 无` | 批量激活扩展 |
| `extActive` | `(ei *ExtInfo) → 无` | 激活扩展 |
| `extGetActive` | `(name string) → *ExtInfo` | 按名查询已激活扩展 |
| `extInactive` | `(ei *ExtInfo) → *ExtInfo` | 停用扩展 |
| `extInactiveByName` | `(name string) → *ExtInfo` | 按名停用扩展 |
| `extInactiveSystem` | `(ei *ExtInfo) → *ExtInfo` | 由核心停用扩展 |
| `getActivatedExtList` | `(d *Dice) → []*ExtInfo` | 获取当前可用的已激活扩展列表 |
| `getActivatedExtListRaw` | `() → []*ExtInfo` | 取现有内部激活列表 |
| `getCharTemplate` | `(dice *Dice) → *GameSystemTemplate` | 解析该群的角色卡规则模板 |
| `getLogState` | `() → GroupLogState` | 读取日志状态快照 |
| `isActive` | `(ctx *MsgContext) → bool` | 检查上下文对应的端点是否在本群启用 |
| `isBot` | `(userID string, detectedAsRobot bool) → bool` | 按群内设置检查用户是否为骰子 |
| `isExtInactivated` | `(name string) → bool` | 检查扩展是否处于未激活集合 |
| `markDirty` | `(d *Dice) → 无` | 标记群组待保存 |
| `marshalJSON` | `() → ([]byte, error)` | 序列化群组 |
| `playerGet` | `(operator engine.DatabaseOperator, id string) → *GroupPlayerInfo` | 读取群内玩家信息，必要时从数据库加载 |
| `removeFromInactivated` | `(name string) → 无` | 从未激活集合移除扩展 |
| `setActivatedExtList` | `(list []*ExtInfo, d *Dice) → 无` | 替换激活列表 |
| `setDefaultHelpGroup` | `(target string) → 无` | 设置群组默认帮助分类 |
| `setLogOn` | `(logOn bool) → 无` | 启用或关闭当前日志 |
| `setLogState` | `(logID uint64, logName string, logOn bool) → 无` | 设置当前日志 ID、名称和开关 |
| `syncExtensionsOnMessage` | `(d *Dice) → 无` | 同步群组扩展状态 |
| `syncWrapperStatus` | `(d *Dice) → bool` | 同步群组扩展包装对象状态 |
| `triggerExtHook` | `(d *Dice, getHook func(*ExtInfo) func()) → 无` | 对激活的扩展执行指定钩子 |
| `unmarshalJSON` | `(data []byte) → error` | 从 JSON 加载群组数据 |

### 查看更深层对象的成员

列表、映射条目和接口的具体对象取决于当前实例。例如 `endPoints` 可为空，`endPoints[i].adapter` 随平台而变，扩展注册表的内容随已加载扩展变化。要查实际加载的对象，在 JS 控制台把 `path` 改成对应路径。示例只打印成员名和类型，不调用方法，也不输出字段值。

```js
const path = ['imSession']; // [] 列出 seal.inst；['imSession', 'endPoints', 0, 'adapter'] 查看第一个适配器
let value = seal.inst;
for (const key of path) value = value?.[key];
if (value == null) {
  console.log('当前实例中没有这个对象');
} else {
  for (const name of Object.keys(value).sort()) {
    console.log(`${name}: ${typeof value[name]}`);
  }
}
```

以 `['imSession']` 为例，输出中有 `endPoints: object` 和 `resolveLiveEndpoint: function`。如果要查看 Go 方法返回对象的成员，先用文档中的签名取得返回值，再把它传给 `Object.keys()`；它的别名可能不同。
