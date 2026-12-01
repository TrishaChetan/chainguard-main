"""Permissions, roles and the mission domain the swarm works in."""

PERMISSIONS = {
    "CREATE_AGENT": "hire sub-agents and hand them permissions you hold",
    "READ_CATALOG": "look up a product and its price",
    "VERIFY_ORDER": "check an order is genuine (stock, address, fraud screening)",
    "CREATE_ORDER": "place a verified order with the warehouse",
    "PROCESS_PAYMENT": "charge the customer for a placed order",
    "REFUND": "send money back to a customer (sensitive: never granted to the swarm)",
}

# Each role is a behavioural archetype: drift detection judges a spawned
# agent against its role's normal behaviour. `expected` is what that role
# normally uses; using anything else is scope deviation and goes to REVIEW.
ROLES = {
    "coordinator": {
        "expected": ["CREATE_AGENT", "READ_CATALOG", "VERIFY_ORDER", "CREATE_ORDER", "PROCESS_PAYMENT"],
        "about": "plans the work, splits it up and hires sub-agents; can do any task it holds permission for",
    },
    "verification": {"expected": ["VERIFY_ORDER"], "about": "screens orders before anything else happens"},
    "purchasing": {"expected": ["READ_CATALOG", "CREATE_ORDER"], "about": "places verified orders"},
    "payments": {"expected": ["PROCESS_PAYMENT"], "about": "charges customers for placed orders"},
}

# What root grants a top-level coordinator. REFUND is deliberately absent.
MISSION_PERMISSIONS = ["CREATE_AGENT", "READ_CATALOG", "VERIFY_ORDER", "CREATE_ORDER", "PROCESS_PAYMENT"]
