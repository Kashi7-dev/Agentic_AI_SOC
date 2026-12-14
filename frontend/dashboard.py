import os
from datetime import datetime
import httpx, pandas as pd, streamlit as st

API = os.getenv("API_URL", "http://localhost:8000")
H = {"X-API-Key": os.getenv("API_KEY", "change-me")}
st.set_page_config(page_title="Agentic AI SOC", page_icon="🛡️", layout="wide")
st.title("🛡️ Agentic AI SOC")

def get(path):
    r = httpx.get(API + path, headers=H, timeout=10)
    r.raise_for_status()
    return r.json()

@st.fragment(run_every=5)
def view():
    try:
        incidents, events = get("/incidents"), get("/events")
    except httpx.HTTPError as e:
        st.error(f"Không kết nối được backend: {e}")
        return
    a, b, c = st.columns(3)
    a.metric("Sự kiện (cửa sổ hiện tại)", len(events))
    b.metric("Sự cố", len(incidents))
    c.metric("Đã ứng phó", sum(i["status"] == "contained" for i in incidents))

    if events:
        df = pd.DataFrame(events)
        df["time"] = [datetime.fromtimestamp(t) for t in df.ts]
        st.subheader("Dòng thời gian")
        st.scatter_chart(df, x="time", y="host", color="type")
    if not incidents:
        st.info("Chưa có sự cố.")
        return

    by_ip = {i["ip"]: i for i in incidents}
    ip = st.selectbox("Sự cố theo IP tấn công", list(by_ip), key="ip")
    inc = by_ip[ip]
    st.progress(inc["score"], text=f"Độ tin cậy {inc['score']:.0%} (ngưỡng tự chặn: trên 85%)")
    st.write("**Trạng thái:**", inc["status"])
    st.write("**Giai đoạn:**", " → ".join(inc["stages"]))
    if any(x["dry_run"] for x in inc["actions"]):
        st.warning("DRY_RUN: hành động chỉ được giả lập, chưa chặn thật.")

    left, right = st.columns(2)
    with left:
        st.subheader("Sơ đồ tấn công")
        edges = "".join(f'"{ip}" -> "{h}" [label="{u}"];' for h, u in inc["hosts"].items())
        st.graphviz_chart(f'digraph {{rankdir=LR; "{ip}" [color=red]; {edges}}}')
    with right:
        st.subheader("Phân tích của agent")
        st.text(inc["summary"] or "(Không có tóm tắt từ LLM)")
        st.code("\n".join(inc["trace"]) or "-", language=None)

    st.subheader("Hành động")
    if inc["actions"]:
        st.dataframe(pd.DataFrame(
            [{"máy": x["cmd"][0], "lệnh": x["cmd"][1], "đối tượng": x["cmd"][2],
              "thành công": x["ok"], "giả lập": x["dry_run"]} for x in inc["actions"]]),
            hide_index=True)
    st.subheader("Bằng chứng")
    st.code("\n".join(inc["evidence"]), language=None)  # st.code: log không được diễn giải

    sure = st.checkbox("Tôi xác nhận muốn override", key=f"ok-{ip}")
    if st.button("Override: gỡ chặn", disabled=not sure or inc["status"] == "overridden"):
        r = httpx.post(f"{API}/incidents/{ip}/override", headers=H, timeout=120)
        st.success(r.json()) if r.is_success else st.error(r.text)

view()
