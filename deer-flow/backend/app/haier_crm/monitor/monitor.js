"use strict";

// 所有查询都使用同源网关会话。浏览器只保存当前页的展示状态，不缓存账号密码、问答或筛选词。
const root = "/api/feishu-monitor";
const byId = id => document.getElementById(id);
const statuses = {answered:"已答复", clarifying:"请求澄清", pending:"待确认", failed:"处理异常", undelivered:"发送失败"};
const chats = {p2p:"单聊", group:"群聊", unknown:"类型未知"};
const state = {today:"", zone:"", days:7, view:"users", sender:"", page:1, data:null, active:null, detail:null};
const svgNS = "http://www.w3.org/2000/svg";
const fmt = new Intl.NumberFormat("zh-CN");
let setup = false;
let searchTimer;

// 一律以文本节点显示外部输入，问答中的富文本、标签和链接不能执行脚本。
function element(tag, text, cls) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}

// 在本地 SVG 中使用固定的图形元素和数值坐标，不执行服务端返回的标记。
function shape(parent, tag, attributes, label) {
  const node = document.createElementNS(svgNS, tag);
  for (const [key,value] of Object.entries(attributes)) node.setAttribute(key, value);
  if (label != null) node.textContent = label;
  parent.append(node);
  return node;
}

// 百分比没有分母时显示空值，避免将没有咨询误读为答复率为零。
function percent(part, total) {
  return total ? Number((100 * part / total).toFixed(1)) + "%" : "—";
}

// 耗时在一分钟以上自动换算，分位数由数据库在全量筛选范围计算。
function elapsed(seconds) {
  if (seconds == null) return "—";
  if (seconds < 60) return (seconds < 0.1 ? "< 0.1" : Number(seconds.toFixed(1))) + " 秒";
  if (seconds < 3600) return Number((seconds/60).toFixed(1)) + " 分钟";
  return Number((seconds/3600).toFixed(1)) + " 小时";
}

// 使用网关指定的业务时区转换时间点，避免跟随查看者设备的时区改变日期。
function timestamp(value, clockOnly=false) {
  if (!value) return "—";
  const date = clockOnly ? {} : {year:"numeric",month:"2-digit",day:"2-digit"};
  return new Intl.DateTimeFormat("zh-CN", {...date, hourCycle:"h23", hour:"2-digit",minute:"2-digit",second:"2-digit", timeZone:state.zone}).format(new Date(value));
}

// 从服务器时间提取业务日期，供跨日自动刷新时更新滚动窗口。
function businessDate(value) {
  return new Intl.DateTimeFormat("sv-SE", {timeZone:state.zone,year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date(value));
}

// 日期控件输入的是日历值，用 UTC 做整日加减，不受本地夏令时切换影响。
function shiftDay(value, delta) {
  const date = new Date(value + "T00:00:00Z");
  date.setUTCDate(date.getUTCDate() + delta);
  return date.toISOString().slice(0,10);
}

// 为查询 POST 携带网关签发的双提交令牌。凭证仅由 HttpOnly 会话 Cookie 管理。
async function api(path, body, signal) {
  const options = {credentials:"same-origin", cache:"no-store", signal};
  if (body) {
    const token = document.cookie.split("; ").find(pair => pair.startsWith("csrf_token="));
    options.method = "POST";
    options.headers = {"Content-Type":"application/json","X-CSRF-Token":token?.slice("csrf_token=".length) || ""};
    options.body = JSON.stringify(body);
  }
  const response = await fetch(root + path, options);
  if (!response.ok) {
    const error = new Error("查询失败");
    error.status = response.status;
    throw error;
  }
  return response.json();
}

// 会话结束时清除所有已展示的数据和未完成请求，避免旧账号内容残留在 DOM。
function clearSession() {
  clearTimeout(searchTimer);
  state.active?.abort();
  state.detail?.abort();
  state.active = state.detail = state.data = null;
  byId("auto").checked = false;
  byId("detail").close();
  for (const id of ["detailBody","rows","trend","ring","breakdown","email","updated","rowCount","users","repeat","total","mix","rate","delivered","median","p95"]) byId(id).replaceChildren();
  byId("workspace").hidden = true;
  byId("gate").hidden = false;
  byId("credentials").hidden = true;
  byId("login").reset();
  byId("retryLogin").hidden = true;
}

// 登录失败和权限不足使用固定文案，绝不把服务器错误体或敏感参数拼到页面上。
async function showGate(status) {
  clearSession();
  setup = false;
  byId("loginError").textContent = "";
  if (status !== 401 && status !== 403) {
    byId("gateTitle").textContent = "监控暂不可用";
    byId("gateHint").textContent = "请检查网关和项目数据库连接后重试。";
    byId("retryLogin").hidden = false;
    return;
  }
  try {
    const response = await fetch("/api/v1/auth/setup-status", {cache:"no-store"});
    if (!response.ok) throw new Error();
    setup = (await response.json()).needs_setup === true;
  } catch {
    return showGate(503);
  }
  byId("gateTitle").textContent = setup ? "设置首个管理员" : "管理员登录";
  byId("gateHint").textContent = setup ? "网关尚未初始化。请在可信网络中设置管理员邮箱和至少 8 位的密码。" : "使用网关管理员账号查看咨询记录。";
  if (status === 403) byId("loginError").textContent = "当前会话无权查看，请使用管理员账号重新登录。";
  byId("credentials").hidden = false;
  byId("confirmField").hidden = !setup;
  const fields = byId("login").elements;
  fields.password.minLength = setup ? 8 : 1;
  fields.password.autocomplete = setup ? "new-password" : "current-password";
  fields.confirm.required = setup;
  byId("signIn").textContent = setup ? "创建管理员并进入" : "登录";
}

// 先验证真实管理员会话，再按服务器日期装载当前范围。权限不足时不会加载明细。
async function enter() {
  try {
    const session = await api("/session");
    state.zone = session.zone;
    state.today = session.today;
    byId("email").textContent = session.email;
    byId("login").reset();
    byId("gate").hidden = true;
    byId("workspace").hidden = false;
    resetFilters();
  } catch (error) {
    await showGate(error.status);
  }
}

// 复用网关首次初始化和后续登录协议，登录表单不会进入查询字符串或本地存储。
async function signIn(event) {
  event.preventDefault();
  const fields = event.currentTarget.elements;
  const error = byId("loginError");
  if (setup && fields.password.value !== fields.confirm.value) {
    error.textContent = "两次输入的密码不一致。";
    return;
  }
  const email = fields.email.value.trim();
  const password = fields.password.value;
  const body = setup ? JSON.stringify({email, password, remember_me:false}) : new URLSearchParams({username:email,password,remember_me:"false"});
  error.textContent = "";
  byId("signIn").disabled = true;
  try {
    const response = await fetch("/api/v1/auth/" + (setup ? "initialize" : "login/local"), {
      method:"POST", body, headers:setup ? {"Content-Type":"application/json"} : {}
    });
    if (response.ok || response.status === 409) await enter();
    else if (response.status === 429) error.textContent = "尝试次数过多，请稍后再试。";
    else if (response.status === 401) error.textContent = "邮箱或密码错误。";
    else error.textContent = setup ? "请检查邮箱，或更换较强的密码。" : "无法登录，请稍后重试。";
  } catch {
    error.textContent = "无法连接网关，请检查网络。";
  } finally {
    fields.password.value = fields.confirm.value = "";
    byId("signIn").disabled = false;
  }
}

// 主动退出同时失效网关会话，网络失败时告知用户仍需完成退出。
async function logout() {
  clearSession();
  try {
    const response = await fetch("/api/v1/auth/logout", {method:"POST"});
    if (!response.ok) throw new Error();
    await showGate(401);
  } catch {
    byId("gateTitle").textContent = "未能确认退出";
    byId("gateHint").textContent = "请恢复网络后重新检查会话并退出。";
    byId("retryLogin").hidden = false;
  }
}

// 切换快捷日期时同步两个日期控件。手动指定日期后不再跟随午夜滚动。
function setDates(days) {
  state.days = days;
  if (days) {
    byId("end").value = state.today;
    byId("start").value = shiftDay(state.today, 1-days);
  }
  for (const button of byId("presets").children) button.setAttribute("aria-pressed", String(Number(button.dataset.days) === days));
}

// 单用户下钻始终保留时间与条件，清除后回到用户汇总。
function focusUser(sender="", name="") {
  state.sender = sender;
  byId("scope").hidden = !sender;
  byId("scope").firstElementChild.textContent = sender ? "用户 · " + (name || sender) : "";
  state.view = sender ? "records" : "users";
  refresh(1);
}

// 重置所有筛选和分页，同时保持用户选择的刷新方式。
function resetFilters() {
  byId("keyword").value = byId("chatType").value = byId("status").value = "";
  byId("size").value = "15";
  setDates(7);
  focusUser();
}

// 在输入变化后撤销旧请求。筛选失效或查询失败时不展示与当前条件不匹配的旧数字。
async function refresh(page=state.page) {
  clearTimeout(searchTimer);
  state.active?.abort();
  const controller = new AbortController();
  state.active = controller;
  const start = byId("start").value;
  const end = byId("end").value;
  const report = byId("report");
  const warning = byId("warning");
  warning.hidden = true;
  if (!start || !end || start > end || !byId("start").validity.valid || !byId("end").validity.valid) {
    report.hidden = true;
    warning.textContent = "请填写有效日期，开始日期不能晚于结束日期。";
    warning.hidden = false;
    state.active = null;
    return;
  }
  state.page = page;
  report.setAttribute("aria-busy","true");
  const query = {start, end, page, view:state.view, sender_id:state.sender, size:Number(byId("size").value),
    keyword:byId("keyword").value.trim(), status:byId("status").value || null, chat_type:byId("chatType").value || null};
  try {
    const result = await api("/query", query, controller.signal);
    if (controller.signal.aborted) return;
    const today = businessDate(result.updated_at);
    if (today !== state.today) {
      state.today = today;
      if (state.days) {
        setDates(state.days);
        return refresh(1);
      }
    }
    if (page > 1 && !result.rows.length) return refresh(1);
    state.data = {...result, query};
    report.hidden = false;
    renderReport();
  } catch (error) {
    if (controller.signal.aborted) return;
    if ([401,403].includes(error.status)) return showGate(error.status);
    report.hidden = true;
    warning.textContent = error.status === 422 ? "请检查日期和搜索条件。" : "无法读取咨询记录，请稍后刷新。";
    warning.hidden = false;
  } finally {
    if (state.active === controller) {
      state.active = null;
      report.setAttribute("aria-busy","false");
    }
  }
}

// 所有指标都来自同一次数据库查询，仅做单位格式化，空集不生成比例或分位数。
function renderReport() {
  const {summary:s, updated_at:updated} = state.data;
  byId("updated").textContent = timestamp(updated,true) + " 更新";
  byId("zone").textContent = "按提问时间统计 · " + state.zone + " · 含首尾日期";
  byId("users").textContent = fmt.format(s.users);
  byId("repeat").textContent = "咨询 2 次及以上 " + fmt.format(s.repeat_users) + " 人";
  byId("total").textContent = fmt.format(s.total);
  byId("mix").textContent = "群聊 " + fmt.format(s.groups) + " 次 · 补充 " + fmt.format(s.followups) + " 次";
  byId("rate").textContent = percent(s.answered,s.total);
  byId("delivered").textContent = "已答复 " + fmt.format(s.answered) + " 次 · 异常 " + fmt.format(s.failed+s.undelivered) + " 次";
  byId("median").textContent = elapsed(s.median);
  byId("p95").textContent = s.p95 == null ? "暂无已答复记录" : "P95 用时 " + elapsed(s.p95);
  renderTrend();
  renderResults();
  renderTable();
}

// 只在有观测的窗口内为缺失时段补零，按日历月、天或小时生成横轴，未来时段留空。
function trendPoints() {
  const {trend,query,interval,updated_at:updated} = state.data;
  const found = new Map(trend.map(row => [row.bucket.slice(0,13),row]));
  const hours = interval === "hour";
  const months = interval === "month";
  const lastDay = query.end < state.today ? query.end : state.today;
  const lastHour = hours && query.start === state.today ? Number(timestamp(updated,true).slice(0,2)) : 23;
  const cursor = new Date((months ? query.start.slice(0,7)+"-01" : query.start) + "T00:00:00Z");
  const points = [];
  while (cursor.toISOString().slice(0,10) <= lastDay) {
    const iso = cursor.toISOString();
    if (hours && (iso.slice(0,10) !== query.start || cursor.getUTCHours() > lastHour)) break;
    const row = found.get(iso.slice(0,13));
    const label = hours ? iso.slice(11,13) + ":00" : months ? iso.slice(0,7) : iso.slice(5,10);
    points.push({label, total:row?.total ?? 0, users:row?.users ?? 0});
    if (hours) cursor.setUTCHours(cursor.getUTCHours()+1);
    else if (months) cursor.setUTCMonth(cursor.getUTCMonth()+1);
    else cursor.setUTCDate(cursor.getUTCDate()+1);
  }
  return points;
}

// 画出同一坐标轴的咨询次数和去重人数，键盘方向键和指针均可逐点查看两个真实数值。
function renderTrend() {
  const host = byId("trend");
  if (!state.data || !host.clientWidth) return;
  host.replaceChildren();
  if (!state.data.trend.length) {
    const empty = element("div", null, "emptyChart");
    const icon = shape(empty,"svg",{"aria-hidden":"true"});
    shape(icon,"use",{href:"#logo"});
    empty.append(element("span","所选范围暂无趋势数据"));
    host.append(empty);
    return;
  }
  const points = trendPoints();
  if (!points.length) return;
  const w = host.clientWidth, h = 188, left = 38, right = w-23, top = 12, bottom = h-30;
  const step = Math.max(1,Math.ceil(Math.max(...points.map(point=>point.total))/4));
  const x = i => points.length===1 ? (left+right)/2 : left+i*(right-left)/(points.length-1);
  const y = n => bottom - (bottom-top)*n/(step*4);
  const plot = shape(host,"svg",{class:"plot",viewBox:"0 0 "+w+" "+h,tabindex:0,role:"slider","aria-label":"咨询趋势，左右键切换时段","aria-valuemin":1,"aria-valuemax":points.length});
  const gradient = shape(shape(plot,"defs",{}),"linearGradient",{id:"area",x1:"0",y1:"0",x2:"0",y2:"1"});
  shape(gradient,"stop",{offset:"0","stop-color":"#6975ff","stop-opacity":.22});
  shape(gradient,"stop",{offset:"1","stop-color":"#6975ff","stop-opacity":.02});
  for (let j=0; j<=4; ++j) {
    const value = step*j;
    shape(plot,"line",{x1:left,x2:right,y1:y(value),y2:y(value),stroke:"#e2e8f3","stroke-dasharray":j?"3 4":"none"});
    shape(plot,"text",{x:left-8,y:y(value)+4,"text-anchor":"end"}, value >= 10000 ? value/10000+"万" : value);
  }
  const count = Math.min(points.length,Math.max(2,Math.floor((right-left)/66)+1));
  for (let i=0; i<count; ++i) {
    const index = Math.round(i*(points.length-1)/Math.max(1,count-1));
    shape(plot,"text",{x:x(index),y:h-6,"text-anchor":"middle"},points[index].label);
  }
  for (const key of ["total","users"]) {
    const main = key === "total";
    const color = main ? "#4a55db" : "#098f92";
    const line = points.map((p,i)=>x(i)+","+y(p[key])).join(" ");
    if (main) shape(plot,"polygon",{points:left+","+bottom+" "+line+" "+right+","+bottom,fill:"url(#area)"});
    shape(plot,"polyline",{points:line,fill:"none",stroke:color,"stroke-width":main?2.6:2.1,"stroke-dasharray":main?"none":"5 3","stroke-linejoin":"round"});
    if (points.length<=31) points.forEach((p,i)=>shape(plot,"circle",{cx:x(i),cy:y(p[key]),r:main?4.1:2.6,fill:color,stroke:"white","stroke-width":1}));
  }
  const marker = shape(plot,"g",{"pointer-events":"none"});
  let index = points.length-1;
  // 将提示框限制在画布内，首尾时段也不会越界。
  function highlight(i, visible=true) {
    index = Math.max(0,Math.min(points.length-1,i));
    const point = points[index];
    const value = "咨询 " + point.total + " 次 · " + point.users + " 人";
    plot.setAttribute("aria-valuenow",index+1);
    plot.setAttribute("aria-valuetext",point.label + " " + value);
    marker.replaceChildren();
    if (!visible) return;
    const offset = Math.min(w-165,Math.max(0,x(index)-80));
    shape(marker,"line",{x1:x(index),x2:x(index),y1:top,y2:bottom,stroke:"#8193b9","stroke-dasharray":"4 3"});
    shape(marker,"rect",{x:offset,y:0,width:165,height:52,rx:9,fill:"#273756"});
    shape(marker,"text",{x:offset+12,y:20,class:"tip"},point.label);
    shape(marker,"text",{x:offset+12,y:40,class:"tip"},value);
  }
  highlight(index,false);
  plot.onpointermove = event => highlight(Math.round((event.clientX-plot.getBoundingClientRect().left-left)*(points.length-1)/(right-left)));
  plot.onpointerleave = plot.onblur = () => highlight(index,false);
  plot.onfocus = () => highlight(index);
  plot.onkeydown = event => {
    if (["ArrowLeft","ArrowRight"].includes(event.key)) {
      event.preventDefault();
      highlight(index+(event.key==="ArrowLeft"?-1:1));
    }
  };
}

// 处理结果互斥，环图总数与列表一致。点选非空状态可以查看同一范围内的异常或澄清记录。
function renderResults() {
  const {summary:s,query} = state.data;
  byId("ring").replaceChildren();
  byId("breakdown").replaceChildren();
  byId("clearStatus").hidden = !query.status;
  const donut = shape(byId("ring"),"svg",{class:"plot",viewBox:"0 0 156 156","aria-hidden":"true"});
  const circle = {cx:78,cy:78,r:64,fill:"none","stroke-width":15};
  shape(donut,"circle",{...circle,stroke:"#eff2f8"});
  shape(donut,"text",{x:78,y:79,class:"ringTotal","text-anchor":"middle"},fmt.format(s.total));
  shape(donut,"text",{x:78,y:99,"text-anchor":"middle"},"咨询次数");
  let offset=0;
  for (const [key,label] of Object.entries(statuses)) {
    if (s[key]) {
      const pct = 100*s[key]/s.total;
      shape(donut,"circle",{...circle,class:key,pathLength:100,"stroke-dasharray":pct+" 100","stroke-dashoffset":-offset,transform:"rotate(-90 78 78)"});
      offset+=pct;
    }
    const button=element("button",null,key);
    button.append(element("i",null,"dot"),element("span",label),element("b",fmt.format(s[key])),element("small",percent(s[key],s.total)));
    button.disabled = !s[key];
    button.title = "筛选" + label + "的咨询";
    button.onclick = () => {
      byId("status").value = key;
      state.view = "records";
      refresh(1);
    };
    byId("breakdown").append(button);
  }
}

// 显示事件提供的姓名或完整的 Open ID。相同姓名仍按各自的 Open ID 过滤。
function identity(row) {
  const label = row.sender_name || row.sender_id;
  const button = element("button",null,"link identity");
  button.title = row.sender_id;
  button.append(element("span",row.sender_name ? label[0] : row.sender_id.slice(-2).toUpperCase(),"avatar"),element("span",label));
  button.onclick = () => focusUser(row.sender_id,row.sender_name);
  const wrapper = element("div");
  wrapper.append(button);
  if (row.sender_name) wrapper.append(element("span",row.sender_id,"secondary"));
  return wrapper;
}

// 使用统一的服务器分页结果渲染两个视图，完整问答只有打开详情时才向后端读取。
function renderTable() {
  const {rows,summary,query} = state.data;
  const users = query.view === "users";
  const count = users ? summary.users : summary.total;
  const pages = Math.ceil(count/query.size);
  const headers = users ? ["咨询用户","咨询次数","已答复","请求澄清","待确认","异常","用时中位数","最近咨询时间","操作"] :
    ["提问时间","咨询用户","会话","咨询内容","回复摘要","处理结果","答复用时","操作"];
  byId("userView").setAttribute("aria-pressed",String(users));
  byId("recordView").setAttribute("aria-pressed",String(!users));
  byId("rowCount").textContent = "共 " + fmt.format(count) + (users ? " 人" : " 条");
  const header = element("tr");
  headers.forEach(title=>header.append(element("th",title)));
  byId("columns").replaceChildren(header);
  byId("rows").replaceChildren();
  byId("empty").hidden = Boolean(count);
  byId("empty").querySelector("p").textContent = query.keyword || query.sender_id || query.status || query.chat_type ?
    "当前条件没有匹配结果，请调整筛选或重置。" : "所选日期内没有记录。监控启用后，已认证的飞书提问会显示在这里。";
  byId("paging").hidden = !count;
  byId("page").textContent = query.page + " / " + pages;
  byId("previous").disabled = query.page <= 1;
  byId("next").disabled = query.page >= pages;
  for (const row of rows) {
    const tr = element("tr");
    const action = element("button",users?"查看咨询":"详情","link");
    action.onclick = users ? () => focusUser(row.sender_id,row.sender_name) : () => openDetail(row.id);
    const values = users ? [identity(row),element("b",fmt.format(row.total)),row.answered,row.clarifying,row.pending,row.errors,elapsed(row.median),timestamp(row.last_at),action] :
      [timestamp(row.asked_at),identity(row),chats[row.chat_type],element("div",row.question,"preview"),element("div",row.reply || "—","preview"),
        element("span",statuses[row.status],"badge "+row.status),elapsed(row.seconds),action];
    for (const [index,value] of values.entries()) {
      const cell = element("td");
      cell.dataset.label = headers[index];
      cell.append(value);
      tr.append(cell);
    }
    byId("rows").append(tr);
  }
}

// 用语义化的定义列表展示元数据，统一处理缺失值。
function definitions(items) {
  const list = element("dl");
  for (const [key,value] of Object.entries(items)) {
    const item = element("dd");
    item.append(value ?? "—");
    list.append(element("dt",key),item);
  }
  return list;
}

// 原文回放只展示已确认发送的部分。用户关闭或会话过期后不会再更新弹窗内容。
async function openDetail(id) {
  const controller = new AbortController();
  state.detail = controller;
  const body = byId("detailBody");
  body.textContent = "正在读取问答…";
  byId("detailTitle").textContent = "咨询详情";
  byId("detail").showModal();
  try {
    const row = await api("/records/" + id, null, controller.signal);
    if (controller.signal.aborted) return;
    const fields = {"咨询用户":row.sender_name ? row.sender_name+" · "+row.sender_id : row.sender_id,
      "会话":chats[row.chat_type] + (row.is_followup ? " · 澄清补充" : ""),
      "提问时间":timestamp(row.asked_at),"处理结果":element("span",statuses[row.status],"badge "+row.status)};
    if (row.finished_at) fields["结束时间"] = timestamp(row.finished_at);
    if (row.status === "answered") fields["答复用时"] = elapsed((new Date(row.finished_at)-new Date(row.asked_at))/1000);
    const info = element("details");
    info.append(element("summary","排查信息"),definitions({"会话 ID":row.chat_id,"消息 ID":row.message_id,"探讨 ID":row.thread_id,
      "已发送卡片":row.card_count,"核验步骤":row.steps}));
    const missing = row.status==="pending" ? "尚未确认终版卡片的发送结果。" : "没有已确认送达的回复正文。";
    body.replaceChildren(definitions(fields),element("h3","用户提问"),element("p",row.question,"question"),
      element("h3",row.status==="undelivered" && row.card_count ? "机器人回复 · 仅部分发送成功" : "机器人回复"),
      element("p",row.reply || missing),info);
  } catch (error) {
    if (controller.signal.aborted) return;
    if ([401,403].includes(error.status)) return showGate(error.status);
    body.textContent = "暂时无法读取这条咨询，请关闭后重试。";
  }
}

// 在指标旁说明计次、状态与分母，防止把飞书发送确认解读为用户满意度。
function explain() {
  byId("detailTitle").textContent = "统计口径";
  byId("detailBody").replaceChildren(definitions({
    "咨询次数":"每条已认证、去重且进入处理的飞书提问或补充计一次。指令、进度更新、分卡和发送重试不重复计数。",
    "咨询用户":"按飞书 Open ID 去重，同群发言人分别统计。重复咨询指当前筛选下至少有两次咨询。",
    "已答复率":"已正常生成并成功发送终版答复的次数 ÷ 筛选范围内的咨询次数。发送成功不能证明已读或问题已解决。",
    "请求澄清":"机器人已发出澄清请求。用户后续补充会作为新一条咨询显示。",
    "待确认":"尚无终版发送结果，可能正在处理或未收到回执。",
    "异常":"处理异常包含运行失败或空回复。发送失败表示终版卡片未全部发送成功。",
    "答复用时":"仅计算已答复记录，从提问入队前到终版发送确认的时长，包含排队时间。P95 表示约 95% 的答复在该时长内完成。",
    "统计范围":"按业务时区和提问日期归属，首尾日期均计入。关键词同时匹配用户、提问和回复。各项统计均受当前筛选条件影响。"
  }));
  byId("detail").showModal();
}

// 一次绑定页面控件，查询结果重绘不重复注册全局监听器。
function initialize() {
  for (const [key,label] of Object.entries(statuses)) byId("status").add(new Option(label,key));
  byId("login").onsubmit = signIn;
  byId("logout").onclick = logout;
  byId("retryLogin").onclick = enter;
  byId("refresh").onclick = () => refresh();
  byId("reset").onclick = resetFilters;
  byId("scope").onclick = () => focusUser();
  byId("presets").onclick = event => {
    if (!event.target.dataset.days) return;
    setDates(Number(event.target.dataset.days));
    refresh(1);
  };
  for (const id of ["start","end"]) byId(id).onchange = () => {setDates(0); refresh(1);};
  for (const id of ["chatType","status","size"]) byId(id).onchange = () => refresh(1);
  byId("clearStatus").onclick = () => {byId("status").value=""; refresh(1);};
  byId("keyword").oninput = event => {
    if (event.isComposing) return;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(()=>refresh(1),350);
  };
  byId("keyword").onkeydown = event => {
    if (event.key==="Enter" && !event.isComposing) refresh(1);
  };
  byId("userView").onclick = () => focusUser();
  byId("recordView").onclick = () => {state.view="records"; refresh(1);};
  byId("next").onclick = () => refresh(state.page+1);
  byId("previous").onclick = () => refresh(state.page-1);
  byId("definitions").onclick = byId("explain").onclick = explain;
  byId("detail").querySelector("button").onclick = () => byId("detail").close();
  byId("detail").onclose = () => {
    state.detail?.abort();
    state.detail = null;
    byId("detailBody").replaceChildren();
  };
  new ResizeObserver(renderTrend).observe(byId("trend"));
  // 仅在前台且没有在途请求时轮询，不影响查看中的弹窗和录入。
  setInterval(()=>{
    if (byId("auto").checked && !document.hidden && !state.active && !byId("workspace").hidden) refresh();
  },30000);
  window.addEventListener("pageshow",event=>{if (event.persisted) {clearSession(); enter();}});
  enter();
}
initialize();
