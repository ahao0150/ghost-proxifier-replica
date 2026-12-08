# 界面设计规范（1.4.0）

本文件记录 Ghost Proxifier 复刻版 1.4.0 的界面重构结果与约束。设计目标：把 Apple 在 WWDC《Designing Fluid Interfaces》《The Details of UI Typography》与《Principles of Great Design》里讲的原则，翻译成桌面 Web（Electron + 原生 CSS）可落地的规则。

原始信息架构与全部功能保持不变；本次只重做视觉、动效与窗口外壳（标题栏），并下架「移动热点」功能。

---

## 1. 布局与窗口外壳

```
┌──────────────────────────────────────────────────────────────┐
│ 标题栏 46px：幽灵图标 · GHOST PROXIFIER │ 当前页 │ 拖拽区 │ 窗口控制 │
├──────────┬────────────────────────────────────┬──────────────┤
│ 侧栏 232 │ 内容区（最大 1180，居中）           │ 检查器 320    │
│ 可折叠 68 │ 页头：大标题 + 副标题 + 动作       │ 按页面显示    │
└──────────┴────────────────────────────────────┴──────────────┘
```

- **无边框窗口**：`BrowserWindow({ frame: false })`，标题栏由渲染层绘制，消除「系统标题栏 + 应用内容」两套视觉语言。
- **贴合 Windows**：窗口控制固定在右上角，每个 46×46 命中区（图形 10×10），关闭悬停 `#c42b1c`，其余悬停为白色 7% 覆盖；拖拽区由 `-webkit-app-region: drag` 承担，因此移动、双击最大化、右键系统菜单由系统原生处理；同时保留 DOM 侧的兜底（`dblclick` → `window-toggle-maximize`，`contextmenu` → `window-menu` 原生菜单）。
- **窗口状态同步**：主进程在 `maximize / unmaximize / enter-full-screen / leave-full-screen` 时推送 `window-state`，渲染层用 `body.is-maximized` 切换「最大化 / 还原」图形，并在启动时调用 `window-state-get` 对齐初始状态。
- **已知取舍**：自绘的最大化按钮不参与 Windows 11 的 Snap Layouts 悬停菜单（该能力由系统捕捉按钮提供）。拖拽、双击最大化、右键系统菜单、关闭到托盘均保留。
- **内容滚动**：`#page-wrap` 是唯一滚动容器；顶部 30px 渐变「滚动边缘」在 `scrollTop > 2` 时淡入，替代吸顶标题栏的 1px 分割线。

## 2. 材质与层次

| 层 | 实现 | 用途 |
| --- | --- | --- |
| 背景 | `body::before` 双色径向渐变 + 深色线性底 | 为玻璃材质提供可感知的深度，不参与滚动 |
| 侧栏 / 检查器 | 2% 白 + `backdrop-filter: blur(30px) saturate(160%)` | 结构性区域，仅一层玻璃 |
| 卡片 / 表格 | 不透明 `#111516` + 1px `rgba(255,255,255,.072)` 描边 | 主要信息承载，避免在玻璃上再叠玻璃 |
| 弹窗 | `rgba(25,30,31,.97)` 渐变 + 30px 阴影 | 唯一带遮罩（scrim + blur）的层 |
| Toast | `rgba(26,31,32,.92)` + 24px blur | 浮动反馈，不阻塞操作 |

原则：**浅色半透明只叠一次**；越大的表面越「厚」（更强模糊、更深阴影）。`prefers-reduced-transparency: reduce` 时全部退化为实色。

## 3. 排版

- 系统字体优先：`Segoe UI Variable Text/Display` → `Segoe UI` → `Microsoft YaHei UI`；数字一律 `tabular-nums`，避免每秒刷新的数值抖动。
- 尺寸相关字距：页面标题 25px / 600 / `-0.022em`；卡片标题 12.5px / 600 / 0；说明文字 11px 三级灰。大字号收紧、正文接近 0，不用一个 `letter-spacing` 贯穿全站。
- 行高与层级：标题 `1.15`，正文 `1.45–1.55`；层级由「字号 + 字重 + 颜色」三者共同表达。
- 单位与密度：基础字号 13px 适合桌面精细指针操作；卡片内边距 14–18px，栅格间距 12px。

## 4. 动效

| 场景 | 时长 | 曲线 |
| --- | --- | --- |
| 按钮 / 导航按下 | 130ms | 即时 `scale(.97)`，按下即反馈 |
| 页面切换 | 220ms | `cubic-bezier(.22,1,.36,1)` 位移 6px + 淡入 |
| 弹窗进入 / 退出 | 340ms / 130ms | 位移 10px + `scale(.972)` → 反向轻退 |
| 开关滑块 | 220ms | `cubic-bezier(.34,1.42,.64,1)`（只有有动量的交互才给回弹） |
| Toast | 340ms / 220ms | 上浮 + 轻微缩放 |

- 只动 `transform` / `opacity`；不用 `@keyframes` 模拟可中断手势。
- 弹窗开合以「内容替换」为中断语义：新弹窗打断退场时直接换内容，不做两段动画。
- `prefers-reduced-motion: reduce`：去掉位移与缩放，保留淡入淡出；所有过渡时长压到 0.001ms。

## 5. 状态与反馈

- **单一反馈来源**：设置保存只由渲染层弹一次 Toast（此前主进程与渲染层各弹一次）。
- 状态色语义固定：绿=已连接/可用，橙=未检测/失败待查，红=失败/危险，蓝=信息。
- 选中态不使用左侧色条堆叠：导航用 7% 白填充 + 绿色图标；上游节点用 5% 绿底 + 2px 左侧短条 + 「当前使用」徽标。
- 列表内重复动作（如「接管」）降级为「绿色软底 + 绿字」，主色只留给每屏真正的主动作。

## 6. 可访问性

- `:focus-visible` 统一 2px 系统蓝焦点环；导航项带 `aria-current="page"`；窗口控制、弹窗关闭均有 `aria-label`。
- 弹窗 `role="dialog" aria-modal="true"`；`Esc` 关闭，点击遮罩关闭。
- 支持 `prefers-reduced-motion`、`prefers-reduced-transparency`、`prefers-contrast: more`（提高描边与文字对比、卡片改为实色）。
- 正文与次级文字在深色底上保持 ≥ 4.5:1 对比；不使用纯黑底 + 纯白字的硬对比。

## 7. 设计令牌

```
颜色  bg #0a0d0e · surface-1 #111516 · surface-2 #161b1c
      text #e9edec · text-2 #a2acab · text-3 #707b7a
      accent #30d158（iOS 深色 systemGreen）· blue #0a84ff · red #ff453a
      hairline rgba(255,255,255,.072) · hairline-strong rgba(255,255,255,.13)
形状  radius 8 / 12 / 16 / 20
动效  ease-out cubic-bezier(.22,1,.36,1) · spring cubic-bezier(.34,1.42,.64,1)
      130ms / 220ms / 340ms
```

## 8. 移动热点下架范围

「移动热点网关」整条链路已删除，避免留下半可用入口：

- 渲染层：导航项、`page-hotspot` 页面、`renderHotspot` 及全部 `hotspot_*` 文案、事件绑定。
- 主进程：`app/hotspot.js`、`hotspot-*` IPC、`gpp_hotspot.ini` 生成、`state.hotspot`、启动与退出清理；旧配置里的 `hotspot` 段与 `core.ports.hotspot` 在加载时被清理。
- 内核：`core-config.js` 的 `GHOST-HOTSPOT` 组与 `ghost-hotspot` listener；`mihomo.js` 的热点端口与组切换。
- 原生层：`native/gw/`（`gppgw.exe` 源码）、`native/windivert/`、CMake 的 `gppgw` 目标与 WinDivert 暂存；WinDivert 开源许可条目同步移除。
- 配套：热点测试文件、热点截图、README 与 `docs/IMPLEMENTATION.md` 的对应章节、`.gitignore` 中的热点产物规则。

> `dist/` 是 1.3.4 时期的旧打包产物，不包含本次改动；需要时用 `npm run package` 重新打包，并把 `gppctl.exe`、`gpp_core_x64.dll` 复制到 `resources/native`。
