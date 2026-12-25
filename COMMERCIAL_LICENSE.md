# FDBase Commercial Licensing Guide / FDBase 商业授权说明

> **版权与商标归属主体（Licensor）**：**宁波星核创智科技有限公司**（Ningbo Xinghe Chuangzhi Technology Co., Ltd.）  
> **适用范围**：`fdbase/fdbase`（服务端与 Web 控制台）、`fdbase/desktop`（桌面客户端与边缘运行时）、`fdbase/ios`（iOS 原生客户端）、`fdbase/android`（Android 原生客户端）  
> **官方授权联系**：`business@fdbase.com` · `https://fdbase.com`

---

## 一、大白话边界对照表（免费 vs 商业授权）

FDBase 采用与 Dify / FastGPT 同源的 **「改良版 Apache-2.0（FDBase Open Source License）」** 架构：让个人与单一企业内部免费、安心地使用全部核心开源能力，同时保留品牌标识、多租户 SaaS 与竞品/OEM 转售的商业授权边界。

| 使用场景 | 开源版是否免费允许 | 详细说明 |
| :--- | :---: | :--- |
| 个人学习、研究、评估、本地部署 | **免费允许** | 无用户数、无功能时限限制 |
| **单一企业/组织内部私有化部署自用** | **免费允许** | 不限公司规模、内部员工数、部门数与 Space 空间数，须保留官方品牌与版权标识 |
| **第三方开发者 / 实施机构为单一甲方提供部署、二开、行业定制与技术咨询** | **免费允许** | 鼓励 FDE、独立顾问与实施团队收取实施/定制/维护服务费，须在官方 UI 中保留 `FDBase` / `Powered by FDBase` 标识 |
| **基于官方 Apache-2.0 SDK（`pkg/extsdk` / `sdk/ts` / `sdk/python`）或 `.fdbpkg` 规范开发独立插件、连接器、行业模板** | **免费允许** | SDK 与协议层采用纯 **Apache-2.0**，开发者可自由选择开源或闭源商用，零传染 |
| **纯无头模式（Headless）调用 OpenAPI 3.1 / MCP / OSDK 接入完全自研前端** | **免费允许（单租户）** | 不使用官方 `web/` / 桌面端 / 移动端界面时，豁免前端 Logo 标识条款；仍须遵守单租户及禁竞品转售条款 |
| **去除、隐藏或替换 `FDBase` Logo / `Powered by FDBase` 标识（商业白标）** | **须购买商业授权** | 包括自定义移除登录页、页脚、关于页或客户端中的 FDBase 品牌与版权信息 |
| **多租户 SaaS / 商业云托管服务** | **须购买商业授权** | 开源版仅定位于单企业私有化（单一 Organization 边界），禁止向多个独立外部组织提供托管或按账号/租户收费的在线服务 |
| **更名/重新打包为通用 AI 底座、低代码平台或 OEM 软硬件一体机对外转售** | **须购买商业授权** | 防止未经授权的竞品化套壳分发与 OEM 商业销售 |

---

## 二、全组织仓库协议分层总览

| 仓库 / 目录 | 开源协议 | 说明 |
| :--- | :--- | :--- |
| `fdbase/fdbase`（核心服务端与 Web 控制台） | **FDBase Open Source License** | Apache-2.0 + 商业附加条款 |
| `fdbase/desktop`（桌面客户端与 Rust Edge） | **FDBase Open Source License** | Apache-2.0 + 商业附加条款 |
| `fdbase/ios`（iOS 原生客户端） | **FDBase Open Source License** | Apache-2.0 + 商业附加条款 |
| `fdbase/android`（Android 原生客户端） | **FDBase Open Source License** | Apache-2.0 + 商业附加条款 |
| `fdbase/fdbase` 下的 `server/pkg/extsdk`、`sdk/ts`、`sdk/python` | **纯 Apache-2.0** | 生态扩展地基，允许任意开源或闭源商用扩展 |
| `fdbase/plugins`、`fdbase/templates`、`fdbase/registry` | **纯 Apache-2.0** | 官方基础示例插件、示范模板与静态索引源 |
| `fdbase/site`（官网与品牌资产） | **All Rights Reserved** | 宁波星核创智科技有限公司保留所有权利 |

---

## 三、如何获取商业授权（Commercial License）

如需以下任意商业授权或企业级服务，请联系 **宁波星核创智科技有限公司**：

1. **商业白标授权（White-Label License）**：合法移除或完全替换 Web 端、桌面端与移动端中的 FDBase 品牌与版权标识；
2. **多租户 SaaS / OEM / 转售授权**：面向多外部组织提供云托管服务、嵌入自有商业软件平台或打包 OEM 软硬件一体机销售；
3. **企业级商业行业精装包（`.fdbpkg`）与原厂定制交付**：深度垂直行业解决方案包、重型企业 ERP 连接器与原厂 SLA 维保支持。

- **商务联系邮箱**：`business@fdbase.com`
- **官方网站**：`https://fdbase.com`
- **法律主体**：宁波星核创智科技有限公司（Ningbo Xinghe Chuangzhi Technology Co., Ltd.）

---

## English Summary

FDBase (`fdbase/fdbase`, `fdbase/desktop`, `fdbase/ios`, and `fdbase/android`) is distributed under the **FDBase Open Source License** (Apache License 2.0 with Additional Conditions) by **Ningbo Xinghe Chuangzhi Technology Co., Ltd.**

- **Free to use**: Personal use, single-organization internal enterprise self-hosting (unlimited internal users/Spaces), single-client deployment & consulting services (with official branding preserved), headless API usage without official frontends (single-tenant), and building open-source or proprietary external extensions via the pure **Apache-2.0** SDKs (`server/pkg/extsdk`, `sdk/ts`, `sdk/python`).
- **Commercial license required**: Removing or altering `FDBase` / `Powered by FDBase` branding in official UIs (white-labeling), operating multi-tenant SaaS or hosted cloud services for multiple independent organizations, or repackaging/reselling FDBase as a competitive platform or OEM appliance.

Contact `business@fdbase.com` for commercial licensing inquiries.
