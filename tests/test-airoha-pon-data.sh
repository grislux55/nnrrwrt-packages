#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# End-to-end mock test suite for airoha-pon-data and tr069-fake table validation.

set -eu

REPO_ROOT="$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)"
PON_DATA="$REPO_ROOT/luci-app-pon/root/usr/libexec/airoha-pon-data"
TR069_APPLY="$REPO_ROOT/airoha-tr069-fake/files/tr069-fake-apply"
TR069_HOTPLUG="$REPO_ROOT/airoha-tr069-fake/files/tr069-fake.hotplug"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/test-airoha-pon-data.XXXXXX")"
cleanup() {
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

assert_eq() {
	local actual="$1" expected="$2" msg="$3"
	[ "$actual" = "$expected" ] || fail "$msg (expected '$expected', got '$actual')"
}

assert_no_tmp_residue() {
	local tmpdir="$1" label="$2" leftover=""
	leftover="$(find "$tmpdir" -mindepth 1 ! -name 'airoha-pon-data.flock' ! -path "$tmpdir/sysinfo" ! -path "$tmpdir/sysinfo/*" -print)"
	[ -z "$leftover" ] || fail "$label left /tmp residue: $leftover"
}

write_pattern_file() {
	local out="$1" size="$2" tag="$3"
	python3 - "$out" "$size" "$tag" <<'PY'
import hashlib, sys
out, size, tag = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
buf = bytearray()
counter = 0
while len(buf) < size:
    buf.extend(hashlib.sha256(tag + counter.to_bytes(4, "big")).digest())
    counter += 1
with open(out, "wb") as f:
    f.write(buf[:size])
PY
}

# Create mock bin directory with nanddump for NAND MTD tests.
MOCK_BIN="$WORK/bin"
mkdir -p "$MOCK_BIN"
cat > "$MOCK_BIN/nanddump" <<'EOF'
#!/bin/sh
len=""
out=""
dev=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		-q|--bb=*) shift ;;
		-l) len="$2"; shift 2 ;;
		-f) out="$2"; shift 2 ;;
		*) dev="$1"; shift ;;
	esac
done
[ -n "$len" ] && [ -n "$out" ] && [ -n "$dev" ] || exit 1
head -c "$len" "$dev" > "$out"
EOF
chmod 0755 "$MOCK_BIN/nanddump"
export PATH="$MOCK_BIN:$PATH"

write_jshn_shim() {
	local dest="$1"
	if [ -r /usr/share/libubox/jshn.sh ]; then
		cp /usr/share/libubox/jshn.sh "$dest"
		return 0
	fi
	cat > "$dest" <<'EOF'
_JSHN_DOC='{}'
_JSHN_PATH='[]'
_JSHN_NL='
'

_jshn_py() {
	_JSHN_DOC="$_JSHN_DOC" _JSHN_PATH="$_JSHN_PATH" python3 - "$@" <<'PY'
import json, os, sys

doc = json.loads(os.environ.get("_JSHN_DOC", "{}"))
path = json.loads(os.environ.get("_JSHN_PATH", "[]"))
op = sys.argv[1]

def cur_node():
    node = doc
    for seg in path:
        node = node[seg]
    return node

if op == "load":
    loaded = json.loads(sys.argv[2])
    if not isinstance(loaded, dict):
        sys.exit(1)
    print(json.dumps(loaded, separators=(",", ":")))
    print("[]")
elif op == "select":
    key = sys.argv[2] if len(sys.argv) > 2 else ""
    if not key:
        path = []
    elif key == "..":
        if path:
            path.pop()
    else:
        node = cur_node()
        if isinstance(node, dict) and key in node:
            path.append(key)
        elif isinstance(node, list) and key.isdigit():
            idx = int(key) - 1
            if 0 <= idx < len(node):
                path.append(idx)
            else:
                sys.exit(1)
        else:
            sys.exit(1)
    print(json.dumps(doc, separators=(",", ":")))
    print(json.dumps(path, separators=(",", ":")))
elif op == "get_var":
    key = sys.argv[2]
    node = cur_node()
    val = None
    if isinstance(node, dict) and key in node:
        val = node[key]
    elif isinstance(node, list) and key.isdigit():
        idx = int(key) - 1
        if 0 <= idx < len(node):
            val = node[idx]
    if val is None:
        sys.stdout.write("")
    elif isinstance(val, bool):
        sys.stdout.write("1" if val else "0")
    else:
        sys.stdout.write(str(val))
elif op == "get_keys":
    node = cur_node()
    if len(sys.argv) > 2 and sys.argv[2]:
        node = node[sys.argv[2]] if isinstance(node, dict) and sys.argv[2] in node else {}
    if isinstance(node, dict):
        sys.stdout.write(" ".join(node.keys()))
    elif isinstance(node, list):
        sys.stdout.write(" ".join(str(i + 1) for i in range(len(node))))
elif op in ("add_object", "add_array", "add_string", "add_int", "add_boolean"):
    name = sys.argv[2] if len(sys.argv) > 2 else ""
    node = cur_node()
    if op == "add_object":
        val = {}
    elif op == "add_array":
        val = []
    elif op == "add_string":
        val = sys.argv[3] if len(sys.argv) > 3 else ""
    elif op == "add_int":
        val = int(sys.argv[3])
    else:
        raw = sys.argv[3] if len(sys.argv) > 3 else "0"
        val = raw not in ("", "0", "false", "False")
    if isinstance(node, dict):
        node[name] = val
        if op in ("add_object", "add_array"):
            path.append(name)
    elif isinstance(node, list):
        node.append(val)
        if op in ("add_object", "add_array"):
            path.append(len(node) - 1)
    print(json.dumps(doc, separators=(",", ":")))
    print(json.dumps(path, separators=(",", ":")))
elif op == "close":
    if path:
        path.pop()
    print(json.dumps(doc, separators=(",", ":")))
    print(json.dumps(path, separators=(",", ":")))
else:
    sys.exit(1)
PY
}

_jshn_apply() {
	local out=""
	out="$(_jshn_py "$@")" || return 1
	_JSHN_DOC="${out%%"$_JSHN_NL"*}"
	_JSHN_PATH="${out#*"$_JSHN_NL"}"
}

json_init() {
	_JSHN_DOC='{}'
	_JSHN_PATH='[]'
}

json_load() {
	_jshn_apply load "$1"
}

json_select() {
	_jshn_apply select "${1:-}"
}

json_get_var() {
	local _var="$1" _key="$2" _def="${3:-}" _val=""
	_val="$(_jshn_py get_var "$_key")" || return 1
	[ -n "$_val" ] || _val="$_def"
	eval "$_var=\$_val"
}

json_get_keys() {
	local _var="$1" _key="${2:-}" _val=""
	_val="$(_jshn_py get_keys "$_key")" || return 1
	eval "$_var=\$_val"
}

json_add_object() {
	_jshn_apply add_object "${1:-}"
}

json_close_object() {
	_jshn_apply close
}

json_add_array() {
	_jshn_apply add_array "${1:-}"
}

json_close_array() {
	_jshn_apply close
}

json_add_string() {
	_jshn_apply add_string "$1" "$2"
}

json_add_int() {
	_jshn_apply add_int "$1" "$2"
}

json_add_boolean() {
	_jshn_apply add_boolean "$1" "$2"
}

json_dump() {
	printf '%s\n' "$_JSHN_DOC"
}
EOF
}

init_mock_root() {
	local root="$1" board_name="$2" model="$3"
	mkdir -p \
		"$root/etc" \
		"$root/dev" \
		"$root/tmp/sysinfo" \
		"$root/sys/class/mtd" \
		"$root/sys/class/ubi" \
		"$root/lib/upgrade" \
		"$root/usr/share/libubox"

	printf '%s\n' "$board_name" > "$root/tmp/sysinfo/board_name"
	printf '%s\n' "$model" > "$root/tmp/sysinfo/model"

	cat > "$root/lib/functions.sh" <<'EOF'
find_mtd_index() {
	local target="$1" dir="" name=""
	for dir in "$PON_DATA_ROOT/sys/class/mtd"/mtd*; do
		[ -r "$dir/name" ] || continue
		name="$(cat "$dir/name" 2>/dev/null)"
		if [ "$name" = "$target" ] || [ "$name" = "\"$target\"" ]; then
			printf '%s\n' "${dir##*/mtd}"
			return 0
		fi
	done
	return 1
}
EOF

	cat > "$root/lib/upgrade/nand.sh" <<'EOF'
nand_find_ubi() {
	local mtd_idx="" dir="" dev="" mnum=""
	mtd_idx="$(find_mtd_index "$1" 2>/dev/null)" || return 1
	for dir in "$PON_DATA_ROOT/sys/class/ubi"/ubi*; do
		[ -d "$dir" ] || continue
		dev="${dir##*/}"
		case "$dev" in *_*) continue ;; esac
		[ -r "$dir/mtd_num" ] || continue
		mnum="$(cat "$dir/mtd_num" 2>/dev/null)"
		if [ "$mnum" = "$mtd_idx" ]; then
			printf '%s\n' "$dev"
			return 0
		fi
	done
	return 1
}

nand_find_volume() {
	local ubidev="$1" want="$2" dir="" name=""
	for dir in "$PON_DATA_ROOT/sys/class/ubi/${ubidev}"_*; do
		[ -r "$dir/name" ] || continue
		name="$(cat "$dir/name" 2>/dev/null)"
		if [ "$name" = "$want" ]; then
			printf '%s\n' "${dir##*/}"
			return 0
		fi
	done
	return 1
}
EOF

	write_jshn_shim "$root/usr/share/libubox/jshn.sh"
}

add_mock_mtd() {
	local root="$1" idx="$2" name="$3" mtype="$4" size="$5" tag="$6"
	mkdir -p "$root/sys/class/mtd/mtd$idx"
	printf '%s\n' "$name" > "$root/sys/class/mtd/mtd$idx/name"
	printf '%s\n' "$mtype" > "$root/sys/class/mtd/mtd$idx/type"
	printf '%s\n' "$size" > "$root/sys/class/mtd/mtd$idx/size"
	if [ -n "$tag" ]; then
		write_pattern_file "$root/dev/mtd$idx" "$size" "$tag"
	fi
}

add_mock_ubi_dev() {
	local root="$1" ubi="$2" mtd_num="$3" bad_peb="$4" max_ec="$5" avail="$6" total="$7"
	mkdir -p "$root/sys/class/ubi/$ubi"
	printf '%s\n' "$mtd_num" > "$root/sys/class/ubi/$ubi/mtd_num"
	printf '%s\n' "$bad_peb" > "$root/sys/class/ubi/$ubi/bad_peb_count"
	printf '%s\n' "$max_ec" > "$root/sys/class/ubi/$ubi/max_ec"
	printf '%s\n' "$avail" > "$root/sys/class/ubi/$ubi/avail_eraseblocks"
	printf '%s\n' "$total" > "$root/sys/class/ubi/$ubi/total_eraseblocks"
}

add_mock_ubi_vol() {
	local root="$1" voldev="$2" name="$3" vtype="$4" rebs="$5" ebsize="$6" dbytes="$7" corr="$8" tag="$9"
	mkdir -p "$root/sys/class/ubi/$voldev"
	printf '%s\n' "$name" > "$root/sys/class/ubi/$voldev/name"
	printf '%s\n' "$vtype" > "$root/sys/class/ubi/$voldev/type"
	printf '%s\n' "$rebs" > "$root/sys/class/ubi/$voldev/reserved_ebs"
	printf '%s\n' "$ebsize" > "$root/sys/class/ubi/$voldev/usable_eb_size"
	printf '%s\n' "$dbytes" > "$root/sys/class/ubi/$voldev/data_bytes"
	printf '%s\n' "$corr" > "$root/sys/class/ubi/$voldev/corrupted"
	if [ -n "$tag" ]; then
		write_pattern_file "$root/dev/$voldev" "$dbytes" "$tag"
	else
		: > "$root/dev/$voldev"
	fi
}

verify_tar_backup() {
	local tar_file="$1" expected_count="$2" root_dev_dir="$3"
	shift 3
	local unpack=""
	unpack="$WORK/unpack-$(basename "$tar_file")"
	rm -rf "$unpack"
	mkdir -p "$unpack"

	tar -xzf "$tar_file" -C "$unpack" || fail "Invalid gzip tar archive: $tar_file"
	[ -f "$unpack/MANIFEST.txt" ] || fail "MANIFEST.txt missing from $tar_file"
	grep -q '^integrity=complete$' "$unpack/MANIFEST.txt" || fail "MANIFEST.txt not complete"
	grep -q "^volumes_ok=$expected_count/$expected_count\$" "$unpack/MANIFEST.txt" ||
		fail "MANIFEST.txt volumes_ok mismatch"

	local spec="" vol="" dev="" sha=""
	for spec in "$@"; do
		vol="${spec%%:*}"
		dev="${spec#*:}"
		[ -f "$unpack/$vol.bin" ] || fail "Missing $vol.bin in backup archive"
		cmp -s "$unpack/$vol.bin" "$root_dev_dir/$dev" || fail "Backup bytes mismatch for $vol"
		sha="$(sha256sum "$unpack/$vol.bin")"
		sha="${sha%% *}"
		grep -q "	$sha	$vol\.bin	" "$unpack/MANIFEST.txt" ||
			fail "MANIFEST.txt SHA-256 mismatch for $vol"
	done
}

# ---------------------------------------------------------------------------
# Case 1: Nokia UBI board (nokia,xg-040g-md-ubi: bosa + ri + boot volumes)
# ---------------------------------------------------------------------------
R_NOKIA="$WORK/root-nokia-ubi"
init_mock_root "$R_NOKIA" "nokia,xg-040g-md-ubi" "Nokia XG-040G-MD (UBI)"
cat > "$R_NOKIA/etc/board.json" <<'EOF'
{
  "pon_data": {
    "bosa": { "type": "ubi", "size": 4096, "parent": "ubi" },
    "ri": { "type": "ubi", "size": 4096, "parent": "ubi" }
  }
}
EOF
add_mock_mtd "$R_NOKIA" 0 "ubi" "nand" 134217728 ""
add_mock_ubi_dev "$R_NOKIA" "ubi0" 0 2 17 300 1024
add_mock_ubi_vol "$R_NOKIA" "ubi0_0" "bosa" "static" 1 4096 4096 0 "nokia-bosa"
add_mock_ubi_vol "$R_NOKIA" "ubi0_1" "ri" "static" 1 4096 4096 0 "nokia-ri"
add_mock_ubi_vol "$R_NOKIA" "ubi0_2" "fip" "static" 2 4096 8192 0 "nokia-fip"
add_mock_ubi_vol "$R_NOKIA" "ubi0_3" "ubootenv" "dynamic" 1 2048 2048 0 "nokia-env1"
add_mock_ubi_vol "$R_NOKIA" "ubi0_4" "ubootenv2" "dynamic" 1 2048 2048 0 "nokia-env2"
add_mock_ubi_vol "$R_NOKIA" "ubi0_5" "rootfs_data" "dynamic" 1 4096 4096 0 "secret-overlay"

status_json="$(PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" status)"
printf '%s\n' "$status_json" | jq -e '
	.board_name == "nokia,xg-040g-md-ubi" and
	.ubi_required == true and
	.ubi_present == true and
	.ubi_device == "ubi0" and
	.fip_nonempty == true and
	.sysupgrade_ready == true and
	(.missing_required | length == 0) and
	.ubi_health.bad_peb_count == 2 and
	.ubi_health.max_ec == 17 and
	.ubi_health.avail_eraseblocks == 300 and
	.ubi_health.total_eraseblocks == 1024 and
	([.volumes[].name] | sort == ["bosa","fip","ri","ubootenv","ubootenv2"]) and
	([.volumes[] | select(.name == "rootfs_data")] | length == 0) and
	([.volumes[] | select(.name == "bosa")][0] | .writable == true and .healthy == true and .corrupted == false) and
	([.volumes[] | select(.name == "fip")][0] | .writable == false and .healthy == true)
' >/dev/null || fail "Nokia UBI status JSON checks failed: $status_json"

PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" read bosa > "$WORK/nokia-bosa.out"
cmp -s "$WORK/nokia-bosa.out" "$R_NOKIA/dev/ubi0_0" || fail "Nokia UBI read bosa bytes mismatch"

PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" read bosa - > "$WORK/nokia-bosa-dash.out"
cmp -s "$WORK/nokia-bosa-dash.out" "$R_NOKIA/dev/ubi0_0" || fail "Nokia UBI read bosa - bytes mismatch"

PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" read fip > "$WORK/nokia-fip.out"
cmp -s "$WORK/nokia-fip.out" "$R_NOKIA/dev/ubi0_2" || fail "Nokia UBI read fip bytes mismatch"

if PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" read rootfs_data > "$WORK/rootfs.out" 2>/dev/null; then
	fail "rootfs_data read should have been rejected"
fi
if PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" read bosa "$WORK/disallowed-out.bin" 2>/dev/null; then
	fail "non-stdout out_path should have been rejected"
fi
[ ! -e "$WORK/disallowed-out.bin" ] || fail "disallowed out_path file was created"

PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" backup-stream > "$WORK/nokia-backup.tar.gz"
verify_tar_backup "$WORK/nokia-backup.tar.gz" 5 "$R_NOKIA/dev" \
	bosa:ubi0_0 ri:ubi0_1 fip:ubi0_2 ubootenv:ubi0_3 ubootenv2:ubi0_4
assert_no_tmp_residue "$R_NOKIA/tmp" "Nokia UBI"

# ---------------------------------------------------------------------------
# Case 2: Corrupted volume & >16 MiB rejection
# ---------------------------------------------------------------------------
printf '1\n' > "$R_NOKIA/sys/class/ubi/ubi0_1/corrupted"
printf '132\n' > "$R_NOKIA/sys/class/ubi/ubi0_2/reserved_ebs"
printf '131072\n' > "$R_NOKIA/sys/class/ubi/ubi0_2/usable_eb_size"
printf '16777217\n' > "$R_NOKIA/sys/class/ubi/ubi0_2/data_bytes"

bad_json="$(PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" status)"
printf '%s\n' "$bad_json" | jq -e '
	.sysupgrade_ready == false and
	([.volumes[] | select(.name == "ri")][0] | .corrupted == true and .status == "corrupted" and .healthy == false) and
	([.volumes[] | select(.name == "fip")][0] | .status == "read_error" and .healthy == false and (.error | contains("16 MiB"))) and
	(.missing_required | index("ri") != null) and
	(.missing_required | index("fip") != null)
' >/dev/null || fail "Corrupted / >16 MiB status checks failed: $bad_json"

if PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" read ri > "$WORK/corrupt.out" 2>/dev/null; then
	fail "Corrupted volume read should have been rejected"
fi
if PON_DATA_ROOT="$R_NOKIA" "$PON_DATA" read fip > "$WORK/oversize.out" 2>/dev/null; then
	fail ">16 MiB volume read should have been rejected"
fi
assert_no_tmp_residue "$R_NOKIA/tmp" "Nokia UBI corrupted/oversize"

# ---------------------------------------------------------------------------
# Case 3: FiberHome factory UBI board
# ---------------------------------------------------------------------------
R_FH="$WORK/root-fiberhome-ubi"
init_mock_root "$R_FH" "fiberhome,hg5585f-ct" "FiberHome HG5585F-CT"
cat > "$R_FH/etc/board.json" <<'EOF'
{
  "pon_data": {
    "factory": { "type": "ubi", "size": 4096, "parent": "ubi" }
  }
}
EOF
add_mock_mtd "$R_FH" 0 "ubi" "nand" 134217728 ""
add_mock_ubi_dev "$R_FH" "ubi0" 0 0 9 512 1024
add_mock_ubi_vol "$R_FH" "ubi0_0" "factory" "static" 1 4096 4096 0 "fh-factory"
add_mock_ubi_vol "$R_FH" "ubi0_1" "fip" "static" 2 4096 8192 0 "fh-fip"
add_mock_ubi_vol "$R_FH" "ubi0_2" "ubootenv" "dynamic" 1 2048 2048 0 "fh-env1"
add_mock_ubi_vol "$R_FH" "ubi0_3" "ubootenv2" "dynamic" 1 2048 2048 0 "fh-env2"

fh_json="$(PON_DATA_ROOT="$R_FH" "$PON_DATA" status)"
printf '%s\n' "$fh_json" | jq -e '
	.board_name == "fiberhome,hg5585f-ct" and
	.ubi_required == true and
	.sysupgrade_ready == true and
	.ubi_health.max_ec == 9 and
	([.volumes[].name] | sort == ["factory","fip","ubootenv","ubootenv2"]) and
	([.volumes[] | select(.name == "factory")][0] | .role == "factory" and .writable == true and .healthy == true)
' >/dev/null || fail "FiberHome UBI status checks failed: $fh_json"

PON_DATA_ROOT="$R_FH" "$PON_DATA" read factory > "$WORK/fh-factory.out"
cmp -s "$WORK/fh-factory.out" "$R_FH/dev/ubi0_0" || fail "FiberHome read factory bytes mismatch"

PON_DATA_ROOT="$R_FH" "$PON_DATA" backup-stream > "$WORK/fh-backup.tar.gz"
verify_tar_backup "$WORK/fh-backup.tar.gz" 4 "$R_FH/dev" \
	factory:ubi0_0 fip:ubi0_1 ubootenv:ubi0_2 ubootenv2:ubi0_3
assert_no_tmp_residue "$R_FH/tmp" "FiberHome UBI"

# ---------------------------------------------------------------------------
# Case 4: Nokia MTD-only board (nokia,xg-040g-mf)
# ---------------------------------------------------------------------------
R_MTD="$WORK/root-nokia-mtd"
init_mock_root "$R_MTD" "nokia,xg-040g-mf" "Nokia XG-040G-MF"
cat > "$R_MTD/etc/board.json" <<'EOF'
{
  "pon_data": {
    "bosa": { "type": "mtd", "size": 4096 },
    "ri": { "type": "mtd", "size": 4096 }
  }
}
EOF
add_mock_mtd "$R_MTD" 1 "bosa" "nand" 4096 "mtd-bosa"
add_mock_mtd "$R_MTD" 2 "ri" "nor" 4096 "mtd-ri"
add_mock_mtd "$R_MTD" 3 "rootfs_data" "nand" 4096 "mtd-forbidden"

mtd_json="$(PON_DATA_ROOT="$R_MTD" "$PON_DATA" status)"
printf '%s\n' "$mtd_json" | jq -e '
	.board_name == "nokia,xg-040g-mf" and
	.ubi_required == false and
	.ubi_present == false and
	.sysupgrade_ready == true and
	([.volumes[].name] | sort == ["bosa","ri"]) and
	([.volumes[] | select(.name == "bosa")][0] | .storage == "mtd" and .volume_type == "mtd-nand" and .healthy == true) and
	([.volumes[] | select(.name == "ri")][0] | .storage == "mtd" and .volume_type == "mtd" and .healthy == true)
' >/dev/null || fail "Nokia MTD status checks failed: $mtd_json"

PON_DATA_ROOT="$R_MTD" "$PON_DATA" read bosa > "$WORK/mtd-bosa.out"
cmp -s "$WORK/mtd-bosa.out" "$R_MTD/dev/mtd1" || fail "Nokia MTD read bosa bytes mismatch"

PON_DATA_ROOT="$R_MTD" "$PON_DATA" read ri > "$WORK/mtd-ri.out"
cmp -s "$WORK/mtd-ri.out" "$R_MTD/dev/mtd2" || fail "Nokia MTD read ri bytes mismatch"

if PON_DATA_ROOT="$R_MTD" "$PON_DATA" read rootfs_data > "$WORK/mtd-rootfs.out" 2>/dev/null; then
	fail "MTD rootfs_data read should have been rejected"
fi
if PON_DATA_ROOT="$R_MTD" "$PON_DATA" read fip > "$WORK/mtd-fip.out" 2>/dev/null; then
	fail "MTD-only board should reject UBI fip volume"
fi

PON_DATA_ROOT="$R_MTD" "$PON_DATA" backup-stream > "$WORK/mtd-backup.tar.gz"
verify_tar_backup "$WORK/mtd-backup.tar.gz" 2 "$R_MTD/dev" bosa:mtd1 ri:mtd2
assert_no_tmp_residue "$R_MTD/tmp" "Nokia MTD"

# ---------------------------------------------------------------------------
# Case 5: tr069-fake routing table validation (1..252) sanity
# ---------------------------------------------------------------------------
check_rt_validator() {
	local script="$1" fn_file="$WORK/validate-rt.sh"
	awk '/^validate_rt_table\(\)/{flag=1} flag{print} flag && /^\}/{exit}' "$script" > "$fn_file"
	[ -s "$fn_file" ] || fail "validate_rt_table not found in $script"

	sh -c '
		. "$1"
		for ok in 1 2 169 251 252; do
			validate_rt_table "$ok" || { echo "rejected valid table: $ok" >&2; exit 1; }
		done
		for bad in "" 0 00 01 0169 253 254 255 256 999 99999999999999999999 main local -1; do
			if validate_rt_table "$bad"; then
				echo "accepted invalid table: $bad" >&2
				exit 1
			fi
		done
	' _ "$fn_file" || fail "validate_rt_table check failed for $script"
}

check_rt_validator "$TR069_APPLY"
check_rt_validator "$TR069_HOTPLUG"

# Run tr069-fake.hotplug end-to-end with spy ip binary to ensure invalid tables never invoke ip.
HOTPLUG_BIN="$WORK/hotplug-bin"
mkdir -p "$HOTPLUG_BIN"
write_jshn_shim "$WORK/hotplug-jshn.sh"
sed "s|\\. /usr/share/libubox/jshn\\.sh|. \"$WORK/hotplug-jshn.sh\"|" "$TR069_HOTPLUG" > "$WORK/hotplug-under-test"
chmod 0755 "$WORK/hotplug-under-test"

cat > "$HOTPLUG_BIN/ip" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$IP_SPY_LOG"
EOF
cat > "$HOTPLUG_BIN/logger" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$LOGGER_SPY_LOG"
EOF
cat > "$HOTPLUG_BIN/uci" <<'EOF'
#!/bin/sh
printf '%s\n' "$MOCK_UCI_TABLE"
EOF
chmod 0755 "$HOTPLUG_BIN/ip" "$HOTPLUG_BIN/logger" "$HOTPLUG_BIN/uci"

for bad_tbl in 0 253 254 255 300 main; do
	IP_SPY_LOG="$WORK/ip-$bad_tbl.log"
	LOGGER_SPY_LOG="$WORK/logger-$bad_tbl.log"
	: > "$IP_SPY_LOG"
	: > "$LOGGER_SPY_LOG"
	PATH="$HOTPLUG_BIN:$PATH" \
		ACTION="ifdown" INTERFACE="tr069" \
		MOCK_UCI_TABLE="$bad_tbl" \
		IP_SPY_LOG="$IP_SPY_LOG" LOGGER_SPY_LOG="$LOGGER_SPY_LOG" \
		"$WORK/hotplug-under-test"
	[ ! -s "$IP_SPY_LOG" ] || fail "hotplug called ip for invalid table $bad_tbl: $(cat "$IP_SPY_LOG")"
	grep -q "Ignoring invalid ip4table" "$LOGGER_SPY_LOG" || fail "hotplug did not log warning for $bad_tbl"
done

IP_SPY_LOG="$WORK/ip-ok.log"
LOGGER_SPY_LOG="$WORK/logger-ok.log"
: > "$IP_SPY_LOG"
: > "$LOGGER_SPY_LOG"
PATH="$HOTPLUG_BIN:$PATH" \
	ACTION="ifdown" INTERFACE="tr069" \
	MOCK_UCI_TABLE="169" \
	IP_SPY_LOG="$IP_SPY_LOG" LOGGER_SPY_LOG="$LOGGER_SPY_LOG" \
	"$WORK/hotplug-under-test"
assert_eq "$(cat "$IP_SPY_LOG")" "-4 route del default table 169" "hotplug valid table 169 ip invocation"

printf 'PASS: all airoha-pon-data and tr069-fake validation tests succeeded\n'
