# Agentic AI SOC - Backend

## Chạy thử (không đụng máy nào, DRY_RUN=1)
    docker compose up -d --build
    docker compose exec ollama ollama pull qwen3:8b
    pip install httpx && python scripts/demo.py
API docs: http://localhost:8000/docs (Swagger cần header X-API-Key)

## Máy nạn nhân (mỗi máy)
    sudo useradd -m -s /bin/bash socagent
    sudo install -m 755 victim/soc-action /usr/local/bin/
    echo 'socagent ALL=(root) NOPASSWD: /usr/local/bin/soc-action' | sudo tee /etc/sudoers.d/socagent
    sudo apt install auditd suricata
    sudo auditctl -w /srv/secret -p r -k sensitive
Đặt log_format = ENRICHED trong auditd.conf. Chạy victim/shipper.py bằng sudo.

## Bật phản ứng thật
Tạo khóa SSH trong ./ssh (id_ed25519, known_hosts), chép public key sang socagent, đặt DRY_RUN=0.
Snapshot máy ảo trước khi thử.

## Điểm tin cậy (ngưỡng > 0.85)
brute force 0.40; đăng nhập được 0.65; lateral +0.25; đọc file nhạy cảm +0.10; gửi dữ liệu +0.25; LLM ±0.04

## Dashboard
http://localhost:8501
