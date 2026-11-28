import os

# Both backends bind only to loopback. Server Proxy checks JupyterHub login
# before forwarding browser requests, including Airflow's admin UI.
c.ServerProxy.servers = {
    "airflow": {
        "port": 8080,
        "absolute_url": True,
        "launcher_entry": {"enabled": False},
    },
    "mlflow": {
        "port": 5000,
        "absolute_url": True,
        "launcher_entry": {"enabled": False},
    },
}
c.ServerApp.root_dir = os.path.expanduser("~/ai-ready")
c.ServerApp.extra_services = ["ai_ready_dashboard"]
c.ServerApp.extra_template_paths = ["/opt/ai-ready"]
c.ServerApp.default_url = "/ai-ready/"
c.LabApp.default_url = "/ai-ready/"
