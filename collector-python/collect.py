import json
from datetime import datetime, timezone
from azure.identity import AzureCliCredential
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.compute import ComputeManagementClient

SUB = "da2c1ede-f5b7-4652-8b16-00036da43dfb"
cred = AzureCliCredential()
val = lambda x: getattr(x, "value", x)

storage = [{"name": a.name,
            "allowBlobPublicAccess": bool(a.allow_blob_public_access),
            "httpsOnly": bool(a.enable_https_traffic_only)}
           for a in StorageManagementClient(cred, SUB).storage_accounts.list()]

nsg_rules = []
for nsg in NetworkManagementClient(cred, SUB).network_security_groups.list_all():
    for r in nsg.security_rules or []:
        ports = [r.destination_port_range] if r.destination_port_range else r.destination_port_ranges
        sources = [r.source_address_prefix] if r.source_address_prefix else r.source_address_prefixes
        for port in ports:
            for src in sources:
                nsg_rules.append({"nsg": nsg.name, "name": r.name, "port": port, "source": src,
                                  "access": val(r.access), "direction": val(r.direction)})

auth = AuthorizationManagementClient(cred, SUB)
role_names, roles = {}, []
for ra in auth.role_assignments.list_for_subscription():
    if ra.role_definition_id not in role_names:
        role_names[ra.role_definition_id] = auth.role_definitions.get_by_id(ra.role_definition_id).role_name
    roles.append({"principal": ra.principal_id, "role": role_names[ra.role_definition_id],
                  "scope": "subscription" if ra.scope == f"/subscriptions/{SUB}" else ra.scope})

disks = [{"name": d.name, "encrypted": bool(d.encryption and d.encryption.type)}
         for d in ComputeManagementClient(cred, SUB).disks.list()]

with open("inventory.json", "w") as f:
    json.dump({"collectedAt": datetime.now(timezone.utc).isoformat(), "storageAccounts": storage,
               "nsgRules": nsg_rules, "roleAssignments": roles, "disks": disks}, f, indent=2)
print("inventory.json written")