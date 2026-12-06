"""Flask 路由层：单节点 CNI 演练页。

页面与 JSON API 共用同一套 CniLab 状态机（单进程内存态，带锁）。
"""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from cni_core import CniError, CniLab


def create_app() -> Flask:
    app = Flask(__name__)
    lab = CniLab()

    def err(exc: CniError):
        response = jsonify(exc.to_dict())
        response.status_code = exc.http_status
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/state")
    def get_state():
        return jsonify(lab.snapshot())

    @app.get("/api/replay")
    def replay():
        """耗尽复盘：最近 10 分钟或网页选定的起止时刻内，各池满时段。"""
        def as_float(value):
            if value in (None, ""):
                return None
            try:
                number = float(value)
            except (TypeError, ValueError):
                raise ValueError(value)
            if number != number or number in (float("inf"), float("-inf")):
                raise ValueError(value)
            return number

        try:
            start_ts = as_float(request.args.get("start"))
            end_ts = as_float(request.args.get("end"))
        except ValueError:
            return jsonify({"error": "invalid_time",
                            "message": "start / end 需为 Unix 秒（可为小数）"}), 400
        if start_ts is not None and end_ts is not None and start_ts > end_ts:
            return jsonify({"error": "invalid_window",
                            "message": "start 不能晚于 end"}), 400
        return jsonify(lab.exhaustion_review(start_ts, end_ts))

    @app.post("/api/pool")
    def set_pool():
        body = request.get_json(silent=True) or {}
        cidr = (body.get("cidr") or "").strip()
        force = bool(body.get("force", False))
        try:
            return jsonify(lab.set_pool(cidr, force=force))
        except CniError as exc:
            return err(exc)

    @app.post("/api/reset")
    def reset():
        return jsonify(lab.reset())

    @app.post("/api/faults")
    def set_faults():
        body = request.get_json(silent=True) or {}
        return jsonify(lab.set_faults(
            drop_add_receipt=body.get("drop_add_receipt"),
            remove_status_unknown=body.get("remove_status_unknown"),
        ))

    @app.post("/api/sandboxes")
    def create_sandbox():
        body = request.get_json(silent=True) or {}
        sandbox_id = (body.get("sandbox_id") or "").strip() or None
        ifname = (body.get("ifname") or "eth0").strip() or "eth0"
        override = body.get("drop_add_receipt")
        override = None if override is None else bool(override)
        try:
            return jsonify(lab.add(sandbox_id, ifname, fault_override=override))
        except CniError as exc:
            return err(exc)

    @app.post("/api/sandboxes/<sandbox_id>/retry")
    def retry_add(sandbox_id: str):
        body = request.get_json(silent=True) or {}
        override = body.get("drop_add_receipt")
        override = None if override is None else bool(override)
        try:
            return jsonify(lab.add(sandbox_id, fault_override=override))
        except CniError as exc:
            return err(exc)

    @app.delete("/api/sandboxes/<sandbox_id>")
    def delete_sandbox(sandbox_id: str):
        body = request.get_json(silent=True) or {}
        override = body.get("remove_status_unknown")
        override = None if override is None else bool(override)
        try:
            return jsonify(lab.delete(sandbox_id, fault_override=override))
        except CniError as exc:
            return err(exc)

    @app.errorhandler(404)
    def not_found(_):
        return jsonify({"error": "not_found", "message": "资源不存在"}), 404

    return app


app = create_app()

if __name__ == "__main__":
    # 单进程 + 线程，状态保存在内存中；Docker Compose 中同样只跑一个副本
    app.run(host="0.0.0.0", port=8000, threaded=True)
