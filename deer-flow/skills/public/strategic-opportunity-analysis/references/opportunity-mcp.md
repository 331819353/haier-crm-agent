# 政企 CRM 只读查询参考

飞书通过 `opportunity_mcp_query` 调用下列工具。示例是该入口的入参，直连 MCP 时将 `tool_name` 改为 `tools/call` 的 `params.name`，原样传递 `params.arguments`。如字段不确定，先用 `opportunity_mcp_list_tools`（直连时用 `tools/list`）核对。凭据由平台注入。

## 战略用户明细 `query_strategic_customer_details`

数据来自 `DM_GECRM.VW_DMGECRM_CUS_D_DTL`。每行是一条客户档案，按 `LATEST_SIGNING_DATE DESC`、`CUS_NAME ASC` 排序，空值排末尾。

| 返回字段 | 含义 | 可选筛选参数 |
| --- | --- | --- |
| `CUS_NAME` / `CUS_NAME_SHORT` | 公司名称 / 用户简称 | 同名字符串 |
| `CUS_UNIFORM_CREDIT` | 统一社会信用代码 | 同名字符串，命中后核对完整代码 |
| `CUS_INDUSTRY_CODE` / `CUS_INDUSTRY_NAME` | 行业代码 / 行业名称 | 同名字符串 |
| `CUS_OWNER_CODE` / `CUS_OWNER_NAME` | 客户负责人代码 / 姓名 | 同名字符串 |
| `CUS_TYPE` | 客户类型 | 字符串，如“母公司”或“子公司” |
| `IS_SIGNED` / `IS_CONTACT` | 是否已签约 / 是否合作 | 同名字符串，按 CRM 实际取值筛选，勿猜测布尔编码 |
| `LATEST_SIGNING_DATE` | 最新签约日期 | `LATEST_SIGNING_DATEStart` / `LATEST_SIGNING_DATEEnd` |
| `OPP_COUNT` | 商机总数 | 数值 `OPP_COUNTMin` / `OPP_COUNTMax` 或字符串 `OPP_COUNT` |
| `FOLLOW_OPP_CODE` | 跟进中商机数量 | 数值 `FOLLOW_OPP_CODEMin` / `FOLLOW_OPP_CODEMax` 或字符串 `FOLLOW_OPP_CODE` |

数量区间含两端。“至少 5 个”用 `Min: 5`，“超过 5 个”用 `Min: 6`，“恰好 5 个”同时传 `Min: 5` 和 `Max: 5`。裸字段按 `TO_CHAR` 模糊匹配，字符串 `"5"` 也可能命中 15。客户类型仅用于区分主体，不能据此推定具体隶属关系。客户行业与商机产业分别统计。

**查 2026 年 10 月最新签约的母公司**

```json
{
  "tool_name": "query_strategic_customer_details",
  "arguments": {
    "CUS_TYPE": "母公司",
    "LATEST_SIGNING_DATEStart": "2026-10-01",
    "LATEST_SIGNING_DATEEnd": "2026-10-31",
    "page": 1,
    "pageSize": 20
  }
}
```

**查科技通讯行业中跟进商机至少 5 个的战略客户**

```json
{
  "tool_name": "query_strategic_customer_details",
  "arguments": {"CUS_INDUSTRY_NAME": "科技通讯", "FOLLOW_OPP_CODEMin": 5, "page": 1, "pageSize": 20}
}
```

## 商机明细 `query_opportunity_details`

数据来自 `DM_GECRM.DMGECRM_OPP_INFO_D_DTL`，按 `PUBLISH_DATE DESC`、`CREATED_DATE DESC` 排序，空值排末尾。

| 返回字段 | 含义 | 可选筛选参数 |
| --- | --- | --- |
| `PUBLISH_DATE` | 商机发布日期 | `publishDateStart` / `publishDateEnd` |
| `USER_NAME` / `GROUP_NAME` | 用户名 / 招标单位关联集团母公司 | 同名字符串，按提问范围选择 |
| `ST_PT_NAME` / `PT_NAME` | 产业生态 / 产业名称 | 同名字符串 |
| `REGION_NAME` | 相关小微名称 | 同名字符串 |
| `STAGE_NAME` / `STATUS_NAME` | 商机阶段 / 状态 | 同名字符串 |
| `OPPORTUNITY_AMOUNT` | 商机登记金额 | 同名字符串，仅模糊匹配 |
| `CREATED_DATE` | 创建时间 | 同名字符串，仅模糊匹配 |

**查 2026 年 11 月发布的赢单商机**

```json
{
  "tool_name": "query_opportunity_details",
  "arguments": {"publishDateStart": "2026-11-01", "publishDateEnd": "2026-11-30", "STAGE_NAME": "赢单", "page": 1, "pageSize": 20}
}
```

不传未声明的金额区间、分组或聚合参数。需要金额、阶段或产业汇总时按实际覆盖的明细计算，注明金额单位与缺失条数。仅在口径一致时合计，商机登记金额不能当作合同额或回款。

## 两个工具共用的约定

- 所有筛选项可选，按 AND 组合。多选“或”条件分开查，无法可靠去重时分列结果。参数名不区分大小写，沿用表中拼写。日期用 `yyyy-MM-dd`，结束日全天计入。文本为包含匹配，最长 4000 字符，`%`、`_`、`!` 按字面量处理。
- `page`、`pageSize` 为整数，分别默认 1、1000。页码从 1 开始，每页 1～10000 条。返回 `table`、`totalRows`、`page`、`pageSize`、`hasMore`、`items`。只问匹配记录数可用小页读取 `totalRows`。统计唯一客户要按完整信用代码核对，不能直接把匹配行数当作去重客户数。
- 翻页时保持条件和每页条数不变，按 `hasMore` 递增页码。需要完整明细却遇到折叠时，缩小每页条数并从第一页重新取数，避免重复累计。若受限于工具预算，说明已覆盖的页和未核实部分。
- 飞书会为超长客户页补充 `pageSummary`，其中 `returnedRows` 是本页实际返回行数，`omittedRows` 是未展示的行数。类型、签约和合作状态分布只覆盖该页。即使 `hasMore=false`，仍须检查明细是否已折叠。
- `items` 中日期时间为 `yyyy-MM-dd HH:mm:ss`，数量与金额为数字，其余为字符串，均可能为 `null`。`totalRows=0`、`items=[]`、`hasMore=false` 表示无匹配记录。
- `isError=true` 时按错误码处理。`UNAUTHORIZED` 提示重新登录，勿用旧凭据重试。`BAD_REQUEST` 先核对字段、类型、日期、区间顺序和分页上限。`UNAVAILABLE` 提示稍后重试或缩小范围。权限不足时说明访问限制，不能把错误解释为零条记录。
