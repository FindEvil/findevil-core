# Velociraptor client uses pinned pyvelociraptor gRPC stubs

Find Evil Core connects to customer Velociraptor servers over mutual TLS gRPC for a
**read-only** import path (agents, alerts, existing collection uploads). We pin
`pyvelociraptor`, `grpcio`, `protobuf`, and `grpcio-tools` and use the stubs
shipped in that package (`api_pb2` / `api_pb2_grpc`) rather than vendoring a
fork of the `.proto` or regenerating stubs in-tree.

We prefer the official MIT client bindings over hand-rolled stubs so channel
setup (`ssl_target_name_override=VelociraptorServer`), `Query`, and
`VFSGetBuffer` stay aligned with upstream. Find Evil Core still **never** calls
`LoadConfigFile`: uploaded `api_client.yaml` is parsed in memory with
`yaml.safe_load`, and only named allowlisted queries are sent (user values in
`VQLEnv`). If these pins fail the dependency audit, stop and report — do not
weaken the audit. Fallback later would be vendored stubs decided in a new ADR.
