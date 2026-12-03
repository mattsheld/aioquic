import os
from pure_mls.keys import SignatureKey, KemKey
from pure_mls.group import MLSGroup, Welcome
from pure_mls.tree import KeyPackage
from pure_mls.hkdf import expand_with_label

print("Step 1: Imports successful")

client_wallet = {
    "name": b"quic-client",
    "sig_key": SignatureKey(),
    "leaf_key": KemKey(),       # ongoing group encryption key
    "init_key": KemKey()        # one-time invitation key
}

client_kp = KeyPackage.create(
    client_wallet["leaf_key"].public_bytes(),
    client_wallet["leaf_key"].public_bytes(),
    client_wallet["sig_key"].public_bytes(),
    client_wallet["name"],
    client_wallet["sig_key"].sign   
)

kp_bytes = client_kp.to_bytes()
print ("Step 2: KeyPackage created successfully", len(kp_bytes), "bytes")

server_wallet = {
    "name": b"quic-server",
    "sig_key": SignatureKey(),
    "leaf_key": KemKey(),       # ongoing group encryption key
}

group_id = os.urandom(16)

server_group = MLSGroup.create(group_id, server_wallet["sig_key"], server_wallet["leaf_key"])

print("Step 3: Server group created successfully, epoch:", server_group.epoch_id)

received_kp = KeyPackage.from_bytes(kp_bytes)
server_group,welcome_msg,group_update = server_group.add_member(received_kp)
welcome_wire_bytes = welcome_msg.to_bytes()

print("Step 4: Server added client to group successfully, epoch:", server_group.epoch_id, "Welcome message size:", len(welcome_wire_bytes), "bytes")

received_welcome = Welcome.from_bytes(welcome_wire_bytes)

client_group = MLSGroup.join(received_welcome, client_wallet["sig_key"], client_wallet["leaf_key"])

del client_wallet["init_key"]  # no longer needed after joining the group

assert client_group.epoch_id == server_group.epoch_id
assert client_group.group_id == server_group.group_id
print("Step 5: Client joined the group successfully, epoch:", client_group.epoch_id)

assert client_group.state.key_schedule == server_group.state.key_schedule
assert client_group.state.epoch_id == server_group.state.epoch_id   

labels = ["quic client hs","quic server hs", "quic client 1rtt", "quic server 1rtt"]
client_secrets = {}
server_secrets = {}
for label in labels:
    client_secrets[label] = expand_with_label(client_group.state.key_schedule.exporter_secret, label, b"", 32)
    server_secrets[label] = expand_with_label(server_group.state.key_schedule.exporter_secret, label, b"", 32)
    assert client_secrets[label] == server_secrets[label]
    print("Step 6: Derived secret for label:", label, "size:", len(client_secrets[label]), "bytes")

assert client_secrets["quic client hs"] != client_secrets["quic server hs"]
print("Step 7 complete: All 4 QUIC keys derived")