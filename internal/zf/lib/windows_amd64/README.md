# libfrostgo.a goes here

`make lib` (or `go run ./cmd/frostgo-lib -goos ... -goarch ... -out internal/zf/lib/windows_amd64`)
builds it from source. It is never committed. This file keeps the directory in the
module, so the linker flag that points here does not warn when it is empty.
