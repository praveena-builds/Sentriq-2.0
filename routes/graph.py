"""
SentriQ 2.0 – Attack Relationship Graph Blueprint
Provides endpoints for retrieving attack graph topology, node connections,
and drill-down incident relationship details with role-based access control.
"""

from flask import Blueprint, jsonify, request, session
from intelligence.attack_graph import attack_graph_engine
from security.authorization import roles_required

graph_bp = Blueprint("graph", __name__, url_prefix="/api/graph")


@graph_bp.route("/topology", methods=["GET"])
def get_graph_topology():
    """Returns nodes and links representing cyber attack relationships."""
    user = session.get("user", {})
    user_role = user.get("role", "ADMIN")
    severity = request.args.get("severity", "ALL")

    graph = attack_graph_engine.build_graph(
        user_role=user_role,
        severity_filter=severity
    )
    return jsonify(graph)


@graph_bp.route("/node/<string:node_id>", methods=["GET"])
def get_node_details(node_id):
    """Returns incident drill-down and connected events for a specific node."""
    user = session.get("user", {})
    user_role = user.get("role", "ADMIN")

    details = attack_graph_engine.get_node_details(
        node_id=node_id,
        user_role=user_role
    )
    return jsonify(details)
