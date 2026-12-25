#!/bin/sh
# Staged, validated, reversible deployment helper for the Scribe systemd service.
# Subcommands:
#   install-bin - CLI-only atomic binary install under DESTDIR+PREFIX; never calls systemctl
#   stage       - install binary and rendered unit (+ optional drop-in) under DESTDIR; never calls systemctl
#   validate    - validate staged or installed binary, unit (+ drop-ins), identity, and working directory
#   activate    - validate, snapshot previous deployment, atomically install, reload/restart once, verify health, rollback on failure
#   rollback    - atomically restore preserved previous deployment and reload/restart once
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

SYSTEMCTL=${SYSTEMCTL:-systemctl}
SYSTEMD_ANALYZE=${SYSTEMD_ANALYZE-systemd-analyze}

fail() {
	_step=$1
	shift
	printf 'deploy: failed at step=%s: %s\n' "$_step" "$*" >&2
	exit 1
}

reject_dotdot() {
	_name=$1
	_val=$2
	case "/$_val/" in
		*/../*) fail "config" "$_name must not contain '..': $_val" ;;
	esac
}

normalize_abs_dir() {
	_name=$1
	_val=$2
	case "$_val" in
		"") fail "config" "$_name must not be empty" ;;
		/*) ;;
		*) fail "config" "$_name must be an absolute path: $_val" ;;
	esac
	reject_dotdot "$_name" "$_val"
	while [ "$_val" != "/" ] && [ "${_val%/}" != "$_val" ]; do
		_val=${_val%/}
	done
	printf '%s' "$_val"
}

validate_service_name() {
	case "$1" in
		""|*/*|*.service?*) fail "config" "invalid service name: $1" ;;
		*.service) ;;
		*) fail "config" "service name must end with .service: $1" ;;
	esac
}

normalize_root() {
	_val=$1
	case "$_val" in
		""|"/") printf '' ;;
		*)
			reject_dotdot "ROOT" "$_val"
			while [ "${_val%/}" != "$_val" ]; do
				_val=${_val%/}
			done
			printf '%s' "$_val"
			;;
	esac
}

# resolve_stage_root resolves a non-root staging directory before any writes occur,
# rejecting empty paths, "..", "/", or symlinks resolving to "/".
resolve_stage_root() {
	_raw=$1
	[ -n "$_raw" ] || fail "stage" "stage requires a non-root DESTDIR; use activate-service for live host activation"
	reject_dotdot "DESTDIR" "$_raw"
	while [ "$_raw" != "/" ] && [ "${_raw%/}" != "$_raw" ]; do
		_raw=${_raw%/}
	done
	[ "$_raw" != "/" ] || fail "stage" "stage requires a non-root DESTDIR; use activate-service for live host activation"

	_probe=$_raw
	_tail=""
	while [ ! -e "$_probe" ] && [ ! -L "$_probe" ]; do
		_base=$(basename "$_probe")
		_parent=$(dirname "$_probe")
		[ "$_parent" != "$_probe" ] || break
		_tail="/${_base}${_tail}"
		_probe=$_parent
	done
	[ -d "$_probe" ] || fail "stage" "DESTDIR ancestor is not a directory: $_probe"
	_phys=$(CDPATH='' cd -- "$_probe" && pwd -P)
	_resolved="${_phys%/}${_tail}"
	if [ -z "$_resolved" ] || [ "$_resolved" = "/" ]; then
		fail "stage" "DESTDIR resolves to /: $_raw"
	fi
	printf '%s' "$_resolved"
}

# ensure_confined_path verifies that no existing path component beneath base_root
# is a symlink that could redirect writes outside the stage root.
ensure_confined_path() {
	_base_root=$1
	_rel=$2
	_cur=$_base_root
	_rest=${_rel#/}
	while [ -n "$_rest" ]; do
		case "$_rest" in
			*/*)
				_seg=${_rest%%/*}
				_rest=${_rest#*/}
				;;
			*)
				_seg=$_rest
				_rest=""
				;;
		esac
		[ -n "$_seg" ] || continue
		_cur="${_cur}/${_seg}"
		if [ -L "$_cur" ]; then
			fail "stage" "refusing to traverse symlink inside stage root: $_cur"
		fi
	done
}

atomic_copy() {
	_src=$1
	_dst=$2
	_mode=$3
	if [ -d "$_dst" ]; then
		printf 'deploy: destination is a directory: %s\n' "$_dst" >&2
		return 1
	fi
	_dir=$(dirname "$_dst")
	_base=$(basename "$_dst")
	mkdir -p "$_dir"
	_tmp="${_dir}/.${_base}.tmp.$$"
	if ! cp "$_src" "$_tmp" || ! chmod "$_mode" "$_tmp" || ! mv -f "$_tmp" "$_dst"; then
		rm -f "$_tmp"
		return 1
	fi
}

render_unit_file() {
	_src=$1
	_dst=$2
	_prefix=$3
	if [ -d "$_dst" ]; then
		printf 'deploy: destination is a directory: %s\n' "$_dst" >&2
		return 1
	fi
	_dir=$(dirname "$_dst")
	_base=$(basename "$_dst")
	mkdir -p "$_dir"
	_tmp="${_dir}/.${_base}.tmp.$$"
	if ! awk -v prefix="$_prefix" '
		BEGIN {
			old = "/usr/local/bin/scribe"
			rep = prefix "/bin/scribe"
		}
		{
			if (index($0, "ExecStart=") == 1) {
				rest = substr($0, 11)
				if (rest == old || index(rest, old " ") == 1 || index(rest, old "\t") == 1) {
					$0 = "ExecStart=" rep substr(rest, length(old) + 1)
				}
			}
			print
		}
	' "$_src" > "$_tmp" || ! chmod 0644 "$_tmp" || ! mv -f "$_tmp" "$_dst"; then
		rm -f "$_tmp"
		return 1
	fi
}

read_binary_version() {
	_bin=$1
	PARSED_VERSION=""
	PARSED_COMMIT=""
	READ_ERR=""
	if [ ! -f "$_bin" ] || [ ! -x "$_bin" ]; then
		READ_ERR="binary is missing or not executable: $_bin"
		return 1
	fi
	if ! _out=$("$_bin" --version 2>&1); then
		READ_ERR="binary --version failed for $_bin: $_out"
		return 1
	fi
	_line=$(printf '%s\n' "$_out" | awk 'NR == 1 { print; exit }')
	if ! _parsed=$(printf '%s\n' "$_line" | awk '
		/^scribe [^[:space:]]+ \([^[:space:]()]+\)$/ {
			ver = $2
			com = $3
			sub(/^\(/, "", com)
			sub(/\)$/, "", com)
			printf "%s\t%s\n", ver, com
			found = 1
		}
		END { if (!found) exit 1 }
	'); then
		READ_ERR="unexpected --version output from $_bin: $_line"
		return 1
	fi
	PARSED_VERSION=$(printf '%s' "$_parsed" | awk -F '\t' '{ print $1 }')
	PARSED_COMMIT=$(printf '%s' "$_parsed" | awk -F '\t' '{ print $2 }')
	return 0
}

check_expected_version() {
	_actual_ver=$1
	_actual_com=$2
	_want_ver=$3
	_want_com=$4
	if [ -n "$_want_ver" ] && [ "$_actual_ver" != "$_want_ver" ]; then
		READ_ERR="version mismatch: got $_actual_ver, want $_want_ver"
		return 1
	fi
	if [ -n "$_want_com" ] && [ "$_actual_com" != "$_want_com" ]; then
		READ_ERR="commit mismatch: got $_actual_com, want $_want_com"
		return 1
	fi
	return 0
}

check_static_user() {
	_user=$1
	if [ -n "${USER_CHECK_CMD:-}" ]; then
		sh -c "$USER_CHECK_CMD" -- "$_user" >/dev/null 2>&1
		return $?
	fi
	id -u "$_user" >/dev/null 2>&1
}

check_static_group() {
	_group=$1
	if [ -n "${GROUP_CHECK_CMD:-}" ]; then
		sh -c "$GROUP_CHECK_CMD" -- "$_group" >/dev/null 2>&1
		return $?
	fi
	if command -v getent >/dev/null 2>&1; then
		getent group "$_group" >/dev/null 2>&1
		return $?
	fi
	[ -r /etc/group ] && awk -F: -v g="$_group" '$1 == g { found = 1 } END { exit !found }' /etc/group
}

# check_secret_files checks that each newline-separated token or credential file
# exists and, when private=1, that other users cannot access it. It looks at
# metadata only and never reads or copies contents.
check_secret_files() {
	_s_root=$1
	_s_private=$3
	while IFS= read -r _s_path; do
		[ -n "$_s_path" ] || continue
		if [ ! -e "${_s_root}${_s_path}" ]; then
			_cleanup_verify
			fail "validate" "token or credential file does not exist or is not visible to this user: ${_s_root}${_s_path}"
		fi
		if [ "$_s_private" = "1" ] && [ -f "${_s_root}${_s_path}" ] && [ -n "$(find -L "${_s_root}${_s_path}" -prune \( -perm -001 -o -perm -002 -o -perm -004 \))" ]; then
			_cleanup_verify
			fail "validate" "token file is accessible to other users (use mode 0600): ${_s_root}${_s_path}"
		fi
	done <<EOF
$2
EOF
}

check_staged_dropin_dir() {
	_dir=$1
	[ -d "$_dir" ] || return 0
	for _f in "$_dir"/*.conf; do
		[ -e "$_f" ] || continue
		case "$(basename "$_f")" in
			override.conf) ;;
			*) fail "validate" "staged drop-in directory may contain only override.conf, found: $_f" ;;
		esac
	done
}

run_systemd_analyze() {
	_verify_root=$1
	_unit_rel=$2
	if [ -z "$SYSTEMD_ANALYZE" ] || [ "$SYSTEMD_ANALYZE" = "none" ]; then
		return 0
	fi
	if ! command -v "$SYSTEMD_ANALYZE" >/dev/null 2>&1; then
		return 0
	fi
	if ! "$SYSTEMD_ANALYZE" --help 2>&1 | grep -q -- '--recursive-errors'; then
		return 0
	fi
	_sa_out=$("$SYSTEMD_ANALYZE" --root="$_verify_root" --recursive-errors=no verify "${_verify_root}${_unit_rel}" 2>&1) || {
		printf '%s\n' "$_sa_out" >&2
		return 1
	}
	return 0
}

# verify_readiness runs an explicit READINESS_CHECK_CMD when set, or on a live host
# (when no custom HEALTH_CHECK_CMD is supplied) performs a bounded TCP connect poll
# against the effective listen address and confirms the unit remains active.
verify_readiness() {
	_listen_addr=$1
	_service=$2
	_norm_root=$3
	_has_health_cmd=$4

	if [ "${READINESS_CHECK_CMD:-}" = "none" ]; then
		return 0
	fi
	if [ -n "${READINESS_CHECK_CMD:-}" ]; then
		SCRIBE_LISTEN_ADDR="$_listen_addr" sh -c "$READINESS_CHECK_CMD"
		return $?
	fi
	# In offline temp-root tests (nonempty ROOT) or when caller provides HEALTH_CHECK_CMD,
	# skip live socket polling.
	if [ -n "$_norm_root" ] || [ "$_has_health_cmd" = "1" ]; then
		return 0
	fi
	if ! command -v python3 >/dev/null 2>&1; then
		return 0
	fi
	python3 - "$_listen_addr" <<'PYEOF' || return 1
import socket, sys, time

addr = sys.argv[1]
if addr.startswith("["):
    host, _, rest = addr[1:].partition("]")
    port = int(rest.lstrip(":"))
else:
    host, _, port_s = addr.rpartition(":")
    port = int(port_s)
if host in ("", "0.0.0.0"):
    host = "127.0.0.1"
elif host == "::":
    host = "::1"

deadline = time.monotonic() + 2.0
last_err = None
while time.monotonic() < deadline:
    try:
        with socket.create_connection((host, port), timeout=0.3):
            sys.exit(0)
    except OSError as exc:
        last_err = exc
        time.sleep(0.1)
sys.stderr.write(f"listener {addr} not ready: {last_err}\n")
sys.exit(1)
PYEOF
	"$SYSTEMCTL" is-active --quiet "$_service"
}

# validate_deployment validates binary, version/commit, unit (+ effective drop-ins),
# least-privilege identity/restrictions, and (when check_host=1) host identity & working dir.
# Sets VALIDATED_VERSION, VALIDATED_COMMIT, and VALIDATED_LISTEN_ADDR on success.
validate_deployment() {
	_v_root=$1
	_v_prefix=$2
	_v_unit_dir=$3
	_v_service=$4
	_v_bin=$5
	_v_unit=$6
	_v_existing_dropin_dir=$7
	_v_extra_dropin_file=$8
	_v_check_host=$9
	_v_exp_ver=${10}
	_v_exp_com=${11}

	if [ ! -f "$_v_unit" ]; then
		fail "validate" "unit file not found: $_v_unit"
	fi
	if ! read_binary_version "$_v_bin"; then
		fail "validate" "$READ_ERR"
	fi
	if ! check_expected_version "$PARSED_VERSION" "$PARSED_COMMIT" "$_v_exp_ver" "$_v_exp_com"; then
		fail "validate" "$READ_ERR (candidate version=$PARSED_VERSION commit=$PARSED_COMMIT)"
	fi
	VALIDATED_VERSION=$PARSED_VERSION
	VALIDATED_COMMIT=$PARSED_COMMIT
	VALIDATED_LISTEN_ADDR="127.0.0.1:8080"

	_verify_root=$(mktemp -d "${TMPDIR:-/tmp}/scribe-verify.XXXXXX")
	_cleanup_verify() { rm -rf "$_verify_root"; }

	mkdir -p "${_verify_root}${_v_prefix}/bin" "${_verify_root}${_v_unit_dir}"
	if ! ln "$_v_bin" "${_verify_root}${_v_prefix}/bin/scribe" 2>/dev/null; then
		cp "$_v_bin" "${_verify_root}${_v_prefix}/bin/scribe"
		chmod 0755 "${_verify_root}${_v_prefix}/bin/scribe"
	fi
	cp "$_v_unit" "${_verify_root}${_v_unit_dir}/${_v_service}"

	_merged_dropin_dir="${_verify_root}${_v_unit_dir}/${_v_service}.d"
	if [ -n "$_v_existing_dropin_dir" ] && [ -d "$_v_existing_dropin_dir" ]; then
		for _f in "$_v_existing_dropin_dir"/*.conf; do
			[ -f "$_f" ] || continue
			mkdir -p "$_merged_dropin_dir"
			cp "$_f" "$_merged_dropin_dir/$(basename "$_f")"
		done
	fi
	if [ -n "$_v_extra_dropin_file" ] && [ -f "$_v_extra_dropin_file" ]; then
		mkdir -p "$_merged_dropin_dir"
		cp "$_v_extra_dropin_file" "$_merged_dropin_dir/override.conf"
	fi

	set -- "${_verify_root}${_v_unit_dir}/${_v_service}"
	if [ -d "$_merged_dropin_dir" ]; then
		for _f in "$_merged_dropin_dir"/*.conf; do
			[ -f "$_f" ] || continue
			set -- "$@" "$_f"
		done
	fi

	_parsed_unit=""
	if ! _parsed_unit=$(awk -v expected_bin="${_v_prefix}/bin/scribe" '
		function trim(s) {
			sub(/^[[:space:]]+/, "", s)
			sub(/[[:space:]]+$/, "", s)
			return s
		}
		function is_true(v,   lv) {
			lv = tolower(v)
			return (lv == "true" || lv == "yes" || lv == "1")
		}
		# Only literal loopback spellings count; names that merely resolve to
		# loopback, an empty host, and wildcard addresses are treated as remote.
		function is_loopback(addr,   host) {
			host = tolower(addr)
			if (substr(host, 1, 1) == "[") {
				host = substr(host, 2)
				sub(/\].*$/, "", host)
				return host == "::1"
			}
			sub(/:[^:]*$/, "", host)
			return host == "localhost" || host ~ /^127\.[0-9]+\.[0-9]+\.[0-9]+$/
		}
		function err(msg) {
			print msg
			failed = 1
			exit 1
		}
		FNR == 1 {
			file_idx++
			section = ""
		}
		{
			line = $0
			sub(/\r$/, "", line)
			t = trim(line)
			if (t == "" || substr(t, 1, 1) == "#" || substr(t, 1, 1) == ";") {
				next
			}
			if (substr(t, 1, 1) == "[" && substr(t, length(t), 1) == "]") {
				section = substr(t, 2, length(t) - 2)
				if (file_idx == 1) {
					base_sections[section] = 1
				}
				next
			}
			eq = index(t, "=")
			if (eq == 0) {
				err("malformed directive in " FILENAME " line " FNR ": " t)
			}
			if (section == "") {
				err("directive outside section in " FILENAME " line " FNR ": " t)
			}
			key = trim(substr(t, 1, eq - 1))
			val = trim(substr(t, eq + 1))
			if (section == "Service") {
				# This parser reads one line at a time; a continued line could hide flags.
				if (t ~ /\\$/) {
					err("line continuation is not supported in [Service]; write " key "= on one line (" FILENAME " line " FNR ")")
				}
				if (key == "Type") {
					svc_type = val
				} else if (key == "DynamicUser") {
					dynamic_user = val
				} else if (key == "User") {
					svc_user = val
				} else if (key == "Group") {
					svc_group = val
				} else if (key == "StateDirectory") {
					state_dir = val
				} else if (key == "WorkingDirectory") {
					working_dir = val
				} else if (key == "NoNewPrivileges") {
					no_new_privs = val
				} else if (key == "PrivateTmp") {
					private_tmp = val
				} else if (key == "ProtectSystem") {
					protect_system = val
				} else if (key == "UMask") {
					svc_umask = val
				} else if (key == "LoadCredential") {
					if (val == "") {
						cred_count = 0
					} else {
						creds[++cred_count] = val
					}
				} else if (key == "SetCredential" || key == "SetCredentialEncrypted") {
					if (val == "") {
						delete inline_creds
					} else {
						inline_creds[substr(val, 1, index(val ":", ":") - 1)] = 1
					}
				} else if (key == "ExecStart") {
					if (val == "") {
						exec_count = 0
						exec_start = ""
					} else {
						exec_count++
						exec_start = val
					}
				}
			}
		}
		END {
			if (failed) exit 1
			if (!base_sections["Unit"] || !base_sections["Service"] || !base_sections["Install"]) {
				err("base unit must define [Unit], [Service], and [Install] sections")
			}
			if (svc_type != "simple") {
				err("Service Type must be simple, got: " svc_type)
			}
			if (exec_count != 1) {
				err("Type=simple requires exactly 1 effective ExecStart (got " exec_count "; drop-ins must reset ExecStart= before overriding)")
			}
			n = split(exec_start, parts, /[[:space:]]+/)
			if (n < 2 || parts[1] != expected_bin || parts[2] != "serve") {
				err("ExecStart must invoke " expected_bin " serve, got: " exec_start)
			}
			listen_addr = "127.0.0.1:8080"
			token_file = ""
			script_dir = ""
			allow_remote = 0
			for (i = 3; i <= n; i++) {
				arg = parts[i]
				gsub(/["\047]/, "", arg)
				if (substr(arg, 1, 1) == "$") {
					err("ExecStart argument " arg " cannot be checked; write the scribe options out in ExecStart")
				}
				if (arg !~ /^--?[a-z]/) {
					continue
				}
				sub(/^--?/, "", arg)
				eq = index(arg, "=")
				name = (eq > 0) ? substr(arg, 1, eq - 1) : arg
				val = (eq > 0) ? substr(arg, eq + 1) : ""
				if (name == "allow-unauthenticated-remote") {
					allow_remote = (eq == 0 || val ~ /^(1|t|T|true|TRUE|True)$/)
					continue
				}
				if (name != "listen" && name != "token-file" && name != "script-dir") {
					continue
				}
				if (eq == 0 && i < n) {
					val = parts[++i]
					gsub(/["\047]/, "", val)
				}
				if (val == "") {
					err("ExecStart --" name " requires " (name == "listen" ? "an address" : "a path"))
				}
				if (name == "listen") {
					listen_addr = val
				} else if (name == "token-file") {
					token_file = val
				} else {
					script_dir = val
				}
			}
			if (!is_loopback(listen_addr) && token_file == "" && !allow_remote) {
				err("ExecStart --listen " listen_addr " is not a loopback address and has no caller authentication, so anyone who can reach it could run scripts; add --token-file PATH (recommended) or accept the risk with --allow-unauthenticated-remote")
			}
			dyn = is_true(dynamic_user)
			if (svc_user == "root" || svc_user == "0") {
				err("Service User must not be root")
			}
			if (svc_group == "root" || svc_group == "0") {
				err("Service Group must not be root")
			}
			if (!dyn && svc_user == "") {
				err("Service must set DynamicUser=yes or a non-root User")
			}
			if (!is_true(no_new_privs)) {
				err("NoNewPrivileges must be enabled")
			}
			if (!is_true(private_tmp)) {
				err("PrivateTmp must be enabled")
			}
			ps = tolower(protect_system)
			if (ps != "full" && ps != "strict" && ps != "true" && ps != "yes") {
				err("ProtectSystem must be full or strict, got: " protect_system)
			}
			if (svc_umask !~ /^0?[0-7][2367][67]$/) {
				err("UMask must restrict group/other access (for example 0077), got: " svc_umask)
			}
			printf "user=%s\ngroup=%s\ndynamic_user=%d\nstate_dir=%s\nworking_dir=%s\nlisten_addr=%s\n", svc_user, svc_group, dyn, state_dir, working_dir, listen_addr
			# Paths only: secret contents are never read by this script. Only the
			# credential that --token-file names must be private; others may be public.
			if (substr(token_file, 1, 1) == "/") {
				printf "token_path=%s\n", token_file
			}
			token_cred = ""
			if (index(token_file, "${CREDENTIALS_DIRECTORY}/") == 1 || index(token_file, "%d/") == 1) {
				token_cred = substr(token_file, index(token_file, "/") + 1)
			}
			if (token_cred in inline_creds) {
				err("the token must not be written in the unit with SetCredential; use LoadCredential=" token_cred ":PATH with a private file")
			}
			# A token path that names no known source could be any of the credentials.
			token_known = (token_file == "" || substr(token_file, 1, 1) == "/")
			for (i = 1; i <= cred_count; i++) {
				if (token_cred != "" && index(creds[i], token_cred ":") == 1) {
					token_known = 1
				}
			}
			for (i = 1; i <= cred_count; i++) {
				sep = index(creds[i], ":")
				path = substr(creds[i], sep + 1)
				is_token = (!token_known || (token_cred != "" && substr(creds[i], 1, sep - 1) == token_cred))
				if (is_token && (sep == 0 || substr(path, 1, 1) != "/" || path ~ /%/)) {
					err("LoadCredential=" creds[i] " may hold the token; give it an absolute path without % specifiers")
				}
				if (substr(path, 1, 1) == "/") {
					printf "%s=%s\n", (is_token ? "token_path" : "credential_path"), path
				}
			}
			if (substr(script_dir, 1, 1) == "/") {
				printf "script_dir=%s\n", script_dir
			}
		}
	' "$@" 2>&1); then
		_cleanup_verify
		fail "validate" "$_parsed_unit (version=$VALIDATED_VERSION commit=$VALIDATED_COMMIT)"
	fi

	_u_user=""
	_u_group=""
	_u_dyn=0
	_u_state=""
	_u_workdir=""
	_u_script_dir=""
	_u_token_paths=""
	_u_credential_paths=""
	while IFS='=' read -r _k _v; do
		case "$_k" in
			user) _u_user=$_v ;;
			group) _u_group=$_v ;;
			dynamic_user) _u_dyn=$_v ;;
			state_dir) _u_state=$_v ;;
			working_dir) _u_workdir=$_v ;;
			listen_addr) VALIDATED_LISTEN_ADDR=$_v ;;
			script_dir) _u_script_dir=$_v ;;
			token_path) _u_token_paths="${_u_token_paths}${_v}
" ;;
			credential_path) _u_credential_paths="${_u_credential_paths}${_v}
" ;;
		esac
	done <<EOF
$_parsed_unit
EOF

	if [ "$_v_check_host" = "1" ]; then
		if [ -n "$_u_user" ]; then
			if ! check_static_user "$_u_user"; then
				_cleanup_verify
				fail "validate" "configured User does not exist: $_u_user (version=$VALIDATED_VERSION commit=$VALIDATED_COMMIT)"
			fi
		fi
		if [ -n "$_u_group" ]; then
			if ! check_static_group "$_u_group"; then
				_cleanup_verify
				fail "validate" "configured Group does not exist: $_u_group (version=$VALIDATED_VERSION commit=$VALIDATED_COMMIT)"
			fi
		fi
		if [ -n "$_u_workdir" ]; then
			_managed_state=0
			if [ -n "$_u_state" ]; then
				case "$_u_workdir" in
					"/var/lib/$_u_state"|"%S/$_u_state") _managed_state=1 ;;
				esac
			fi
			if [ "$_managed_state" = "0" ] && [ ! -d "${_v_root}${_u_workdir}" ]; then
				_cleanup_verify
				fail "validate" "WorkingDirectory does not exist: ${_v_root}${_u_workdir} (version=$VALIDATED_VERSION commit=$VALIDATED_COMMIT)"
			fi
		fi
		if [ -n "$_u_script_dir" ] && [ ! -d "${_v_root}${_u_script_dir}" ]; then
			_cleanup_verify
			fail "validate" "--script-dir does not exist: ${_v_root}${_u_script_dir} (version=$VALIDATED_VERSION commit=$VALIDATED_COMMIT)"
		fi
		check_secret_files "$_v_root" "$_u_token_paths" 1
		check_secret_files "$_v_root" "$_u_credential_paths" 0
	fi

	if ! run_systemd_analyze "$_verify_root" "${_v_unit_dir}/${_v_service}"; then
		_cleanup_verify
		fail "validate" "systemd-analyze verify failed (version=$VALIDATED_VERSION commit=$VALIDATED_COMMIT)"
	fi

	_cleanup_verify
}

write_rollback_meta() {
	_meta_file=$1
	_dir=$(dirname "$_meta_file")
	mkdir -p "$_dir" || return 1
	_tmp="${_meta_file}.tmp.$$"
	if ! cat > "$_tmp" <<EOF || ! chmod 0644 "$_tmp" || ! mv -f "$_tmp" "$_meta_file"; then
PREV_HAD_BIN=$PREV_HAD_BIN
PREV_HAD_UNIT=$PREV_HAD_UNIT
PREV_HAD_DROPIN=$PREV_HAD_DROPIN
DROPIN_MODIFIED=$DROPIN_MODIFIED
PREV_WAS_ACTIVE=$PREV_WAS_ACTIVE
PREV_WAS_ENABLED=$PREV_WAS_ENABLED
PREV_VERSION=$PREV_VERSION
PREV_COMMIT=$PREV_COMMIT
EOF
		rm -f "$_tmp"
		return 1
	fi
}

read_rollback_meta() {
	_meta_file=$1
	PREV_HAD_BIN=0
	PREV_HAD_UNIT=0
	PREV_HAD_DROPIN=0
	DROPIN_MODIFIED=0
	PREV_WAS_ACTIVE=0
	PREV_WAS_ENABLED=0
	PREV_VERSION=""
	PREV_COMMIT=""
	[ -f "$_meta_file" ] || return 1
	while IFS='=' read -r _k _v; do
		case "$_k" in
			PREV_HAD_BIN) PREV_HAD_BIN=$_v ;;
			PREV_HAD_UNIT) PREV_HAD_UNIT=$_v ;;
			PREV_HAD_DROPIN) PREV_HAD_DROPIN=$_v ;;
			DROPIN_MODIFIED) DROPIN_MODIFIED=$_v ;;
			PREV_WAS_ACTIVE) PREV_WAS_ACTIVE=$_v ;;
			PREV_WAS_ENABLED) PREV_WAS_ENABLED=$_v ;;
			PREV_VERSION) PREV_VERSION=$_v ;;
			PREV_COMMIT) PREV_COMMIT=$_v ;;
		esac
	done < "$_meta_file"
}

# publish_snapshot atomically replaces rollback_dir with a fully prepared snapshot dir,
# preserving the previous rollback target if snapshot preparation fails.
publish_snapshot() {
	_new_dir=$1
	_target_dir=$2
	_old_dir="${_target_dir}.old.$$"
	rm -rf "$_old_dir"
	if [ -e "$_target_dir" ]; then
		if ! mv "$_target_dir" "$_old_dir"; then
			rm -rf "$_new_dir"
			return 1
		fi
	fi
	if ! mv "$_new_dir" "$_target_dir"; then
		if [ -e "$_old_dir" ]; then
			mv "$_old_dir" "$_target_dir" 2>/dev/null || true
		fi
		rm -rf "$_new_dir"
		return 1
	fi
	rm -rf "$_old_dir"
	return 0
}

restore_snapshot() {
	_r_root=$1
	_r_prefix=$2
	_r_unit_dir=$3
	_r_service=$4
	_r_rollback_dir=$5
	_r_did_enable=$6
	_r_did_start=$7

	_live_bin="${_r_root}${_r_prefix}/bin/scribe"
	_live_unit="${_r_root}${_r_unit_dir}/${_r_service}"
	_live_dropin_dir="${_r_root}${_r_unit_dir}/${_r_service}.d"
	_live_dropin="${_live_dropin_dir}/override.conf"

	RESTORE_OK=1

	# Stop a newly started failed release before restoring/removing when prior state was inactive.
	if [ "$_r_did_start" = "1" ] && [ "$PREV_WAS_ACTIVE" != "1" ]; then
		if ! "$SYSTEMCTL" stop "$_r_service" >/dev/null 2>&1; then
			RESTORE_OK=0
		fi
	fi

	# Restore disabled state before unit removal/reload so enablement links do not linger.
	if [ "$_r_did_enable" = "1" ] && { [ "$PREV_HAD_UNIT" != "1" ] || [ "$PREV_WAS_ENABLED" != "1" ]; }; then
		if ! "$SYSTEMCTL" disable --no-reload "$_r_service" >/dev/null 2>&1; then
			RESTORE_OK=0
		fi
	fi

	if [ "$PREV_HAD_BIN" = "1" ]; then
		if [ ! -f "${_r_rollback_dir}/scribe.prev" ] || ! atomic_copy "${_r_rollback_dir}/scribe.prev" "$_live_bin" 0755; then
			RESTORE_OK=0
		fi
	else
		if ! rm -f "$_live_bin" || [ -e "$_live_bin" ]; then
			RESTORE_OK=0
		fi
	fi

	if [ "$PREV_HAD_UNIT" = "1" ]; then
		if [ ! -f "${_r_rollback_dir}/${_r_service}.prev" ] || ! atomic_copy "${_r_rollback_dir}/${_r_service}.prev" "$_live_unit" 0644; then
			RESTORE_OK=0
		fi
	else
		if ! rm -f "$_live_unit" || [ -e "$_live_unit" ]; then
			RESTORE_OK=0
		fi
	fi

	if [ "$DROPIN_MODIFIED" = "1" ]; then
		if [ "$PREV_HAD_DROPIN" = "1" ]; then
			if [ ! -f "${_r_rollback_dir}/override.conf.prev" ] || ! atomic_copy "${_r_rollback_dir}/override.conf.prev" "$_live_dropin" 0644; then
				RESTORE_OK=0
			fi
		else
			if ! rm -f "$_live_dropin" || [ -e "$_live_dropin" ]; then
				RESTORE_OK=0
			fi
			rmdir "$_live_dropin_dir" 2>/dev/null || true
		fi
	fi

	if ! "$SYSTEMCTL" daemon-reload >/dev/null 2>&1; then
		RESTORE_OK=0
	fi
	if [ "$PREV_HAD_UNIT" = "1" ] && [ "$PREV_WAS_ACTIVE" = "1" ]; then
		if ! "$SYSTEMCTL" restart "$_r_service" >/dev/null 2>&1; then
			RESTORE_OK=0
		elif ! "$SYSTEMCTL" is-active --quiet "$_r_service" >/dev/null 2>&1; then
			RESTORE_OK=0
		fi
	fi
	[ "$RESTORE_OK" = "1" ]
}

cmd_install_bin() {
	_destdir=""
	_prefix="/usr/local"
	_binary="$REPO_ROOT/bin/scribe"

	while [ $# -gt 0 ]; do
		case "$1" in
			--destdir) _destdir=$2; shift 2 ;;
			--prefix) _prefix=$2; shift 2 ;;
			--binary) _binary=$2; shift 2 ;;
			*) fail "install" "unknown argument: $1" ;;
		esac
	done

	_prefix=$(normalize_abs_dir "PREFIX" "$_prefix")
	_norm_dest=$(normalize_root "$_destdir")
	[ -f "$_binary" ] || fail "install" "built binary not found: $_binary"
	if [ -n "$_norm_dest" ]; then
		ensure_confined_path "$_norm_dest" "${_prefix}/bin/scribe"
	fi
	atomic_copy "$_binary" "${_norm_dest}${_prefix}/bin/scribe" 0755 || fail "install" "failed to install binary to ${_norm_dest}${_prefix}/bin/scribe"
}

cmd_stage() {
	_destdir=""
	_prefix="/usr/local"
	_unit_dir="/etc/systemd/system"
	_service="scribe.service"
	_binary="$REPO_ROOT/bin/scribe"
	_unit_src="$REPO_ROOT/deploy/scribe.service"
	_dropin=""
	_exp_ver=""
	_exp_com=""

	while [ $# -gt 0 ]; do
		case "$1" in
			--destdir) _destdir=$2; shift 2 ;;
			--prefix) _prefix=$2; shift 2 ;;
			--unit-dir) _unit_dir=$2; shift 2 ;;
			--service) _service=$2; shift 2 ;;
			--binary) _binary=$2; shift 2 ;;
			--unit) _unit_src=$2; shift 2 ;;
			--dropin) _dropin=$2; shift 2 ;;
			--expected-version) _exp_ver=$2; shift 2 ;;
			--expected-commit) _exp_com=$2; shift 2 ;;
			*) fail "stage" "unknown argument: $1" ;;
		esac
	done

	_prefix=$(normalize_abs_dir "PREFIX" "$_prefix")
	_unit_dir=$(normalize_abs_dir "SYSTEMD_UNIT_DIR" "$_unit_dir")
	validate_service_name "$_service"
	_stage_root=$(resolve_stage_root "$_destdir")

	[ -f "$_binary" ] || fail "stage" "built binary not found: $_binary (run make build first)"
	[ -f "$_unit_src" ] || fail "stage" "unit template not found: $_unit_src"
	if [ -n "$_dropin" ] && [ ! -f "$_dropin" ]; then
		fail "stage" "drop-in file not found: $_dropin"
	fi

	# Check destination ancestors before the first write to prevent symlink escapes.
	ensure_confined_path "$_stage_root" "${_prefix}/bin/scribe"
	ensure_confined_path "$_stage_root" "${_unit_dir}/${_service}"
	ensure_confined_path "$_stage_root" "${_unit_dir}/${_service}.d/override.conf"

	_stage_dropin_dir="${_stage_root}${_unit_dir}/${_service}.d"
	_stage_dropin="${_stage_dropin_dir}/override.conf"

	atomic_copy "$_binary" "${_stage_root}${_prefix}/bin/scribe" 0755 || fail "stage" "failed to stage binary"
	render_unit_file "$_unit_src" "${_stage_root}${_unit_dir}/${_service}" "$_prefix" || fail "stage" "failed to stage unit"
	if [ -n "$_dropin" ]; then
		render_unit_file "$_dropin" "$_stage_dropin" "$_prefix" || fail "stage" "failed to stage drop-in"
	else
		# Clear any stale managed override.conf when re-staging into a nonempty stage root without DROPIN.
		if [ -f "$_stage_dropin" ]; then
			rm -f "$_stage_dropin"
			rmdir "$_stage_dropin_dir" 2>/dev/null || true
		fi
	fi
	check_staged_dropin_dir "$_stage_dropin_dir"

	validate_deployment \
		"$_stage_root" \
		"$_prefix" \
		"$_unit_dir" \
		"$_service" \
		"${_stage_root}${_prefix}/bin/scribe" \
		"${_stage_root}${_unit_dir}/${_service}" \
		"" \
		"$_stage_dropin" \
		"0" \
		"$_exp_ver" \
		"$_exp_com"

	printf 'staged scribe %s (%s) under %s (prefix=%s)\n' "$VALIDATED_VERSION" "$VALIDATED_COMMIT" "$_stage_root" "$_prefix"
}

cmd_validate() {
	_root="/"
	_prefix="/usr/local"
	_unit_dir="/etc/systemd/system"
	_service="scribe.service"
	_check_host=0
	_exp_ver=""
	_exp_com=""

	while [ $# -gt 0 ]; do
		case "$1" in
			--root|--destdir) _root=$2; shift 2 ;;
			--prefix) _prefix=$2; shift 2 ;;
			--unit-dir) _unit_dir=$2; shift 2 ;;
			--service) _service=$2; shift 2 ;;
			--check-host) _check_host=1; shift ;;
			--expected-version) _exp_ver=$2; shift 2 ;;
			--expected-commit) _exp_com=$2; shift 2 ;;
			*) fail "validate" "unknown argument: $1" ;;
		esac
	done

	_prefix=$(normalize_abs_dir "PREFIX" "$_prefix")
	_unit_dir=$(normalize_abs_dir "SYSTEMD_UNIT_DIR" "$_unit_dir")
	validate_service_name "$_service"
	_norm_root=$(normalize_root "$_root")

	validate_deployment \
		"$_norm_root" \
		"$_prefix" \
		"$_unit_dir" \
		"$_service" \
		"${_norm_root}${_prefix}/bin/scribe" \
		"${_norm_root}${_unit_dir}/${_service}" \
		"${_norm_root}${_unit_dir}/${_service}.d" \
		"" \
		"$_check_host" \
		"$_exp_ver" \
		"$_exp_com"

	printf 'validated scribe %s (%s) (prefix=%s)\n' "$VALIDATED_VERSION" "$VALIDATED_COMMIT" "$_prefix"
}

cmd_activate() {
	_stage_dir=""
	_binary=""
	_unit_src="$REPO_ROOT/deploy/scribe.service"
	_dropin=""
	_root="/"
	_prefix="/usr/local"
	_unit_dir="/etc/systemd/system"
	_service="scribe.service"
	_rollback_dir=""
	_exp_ver=""
	_exp_com=""
	_health_cmd=""

	while [ $# -gt 0 ]; do
		case "$1" in
			--stage-dir) _stage_dir=$2; shift 2 ;;
			--binary) _binary=$2; shift 2 ;;
			--unit) _unit_src=$2; shift 2 ;;
			--dropin) _dropin=$2; shift 2 ;;
			--root) _root=$2; shift 2 ;;
			--prefix) _prefix=$2; shift 2 ;;
			--unit-dir) _unit_dir=$2; shift 2 ;;
			--service) _service=$2; shift 2 ;;
			--rollback-dir) _rollback_dir=$2; shift 2 ;;
			--expected-version) _exp_ver=$2; shift 2 ;;
			--expected-commit) _exp_com=$2; shift 2 ;;
			--health-check) _health_cmd=$2; shift 2 ;;
			*) fail "activate" "unknown argument: $1" ;;
		esac
	done

	_prefix=$(normalize_abs_dir "PREFIX" "$_prefix")
	_unit_dir=$(normalize_abs_dir "SYSTEMD_UNIT_DIR" "$_unit_dir")
	validate_service_name "$_service"
	_norm_root=$(normalize_root "$_root")
	if [ -z "$_rollback_dir" ]; then
		_rollback_dir="${_norm_root}${_prefix}/lib/scribe/rollback"
	fi

	if [ -n "$_stage_dir" ] && { [ -n "$_binary" ] || [ -n "$_dropin" ]; }; then
		fail "activate" "--stage-dir cannot be combined with --binary or --dropin"
	fi
	_temp_stage=""
	if [ -z "$_stage_dir" ]; then
		[ -n "$_binary" ] || _binary="$REPO_ROOT/bin/scribe"
		_temp_stage=$(mktemp -d "${TMPDIR:-/tmp}/scribe-stage.XXXXXX")
		trap 'rm -rf "$_temp_stage"' EXIT
		set -- --destdir "$_temp_stage" --prefix "$_prefix" --unit-dir "$_unit_dir" --service "$_service" --binary "$_binary" --unit "$_unit_src"
		if [ -n "$_dropin" ]; then
			set -- "$@" --dropin "$_dropin"
		fi
		if [ -n "$_exp_ver" ]; then
			set -- "$@" --expected-version "$_exp_ver"
		fi
		if [ -n "$_exp_com" ]; then
			set -- "$@" --expected-commit "$_exp_com"
		fi
		cmd_stage "$@" >/dev/null
		_stage_dir=$_temp_stage
	fi
	_stage_root=$(resolve_stage_root "$_stage_dir")

	_cand_bin="${_stage_root}${_prefix}/bin/scribe"
	_cand_unit="${_stage_root}${_unit_dir}/${_service}"
	_cand_dropin_dir="${_stage_root}${_unit_dir}/${_service}.d"
	_cand_dropin="${_cand_dropin_dir}/override.conf"

	_live_bin="${_norm_root}${_prefix}/bin/scribe"
	_live_unit="${_norm_root}${_unit_dir}/${_service}"
	_live_dropin_dir="${_norm_root}${_unit_dir}/${_service}.d"
	_live_dropin="${_live_dropin_dir}/override.conf"

	# Reject extra staged drop-in files so validation matches exactly what activation installs.
	check_staged_dropin_dir "$_cand_dropin_dir"

	# Validate candidate against host identity, working directories, and preserved drop-ins
	# BEFORE touching any live file or calling systemctl.
	validate_deployment \
		"$_norm_root" \
		"$_prefix" \
		"$_unit_dir" \
		"$_service" \
		"$_cand_bin" \
		"$_cand_unit" \
		"$_live_dropin_dir" \
		"$_cand_dropin" \
		"1" \
		"$_exp_ver" \
		"$_exp_com"

	_cand_ver=$VALIDATED_VERSION
	_cand_com=$VALIDATED_COMMIT
	_cand_listen=$VALIDATED_LISTEN_ADDR

	# Prepare complete rollback snapshot in a sibling directory before publishing it,
	# so a snapshot failure never destroys an existing rollback target.
	PREV_HAD_BIN=0
	PREV_HAD_UNIT=0
	PREV_HAD_DROPIN=0
	DROPIN_MODIFIED=0
	PREV_WAS_ACTIVE=0
	PREV_WAS_ENABLED=0
	PREV_VERSION=""
	PREV_COMMIT=""

	mkdir -p "$(dirname "$_rollback_dir")"
	_snap_tmp="${_rollback_dir}.new.$$"
	rm -rf "$_snap_tmp"
	mkdir -p "$_snap_tmp"

	if [ -f "$_live_bin" ]; then
		PREV_HAD_BIN=1
		if ! atomic_copy "$_live_bin" "${_snap_tmp}/scribe.prev" 0755; then
			rm -rf "$_snap_tmp"
			fail "snapshot" "failed to back up previous binary"
		fi
		if read_binary_version "$_live_bin"; then
			PREV_VERSION=$PARSED_VERSION
			PREV_COMMIT=$PARSED_COMMIT
		fi
	fi
	if [ -f "$_live_unit" ]; then
		PREV_HAD_UNIT=1
		if ! atomic_copy "$_live_unit" "${_snap_tmp}/${_service}.prev" 0644; then
			rm -rf "$_snap_tmp"
			fail "snapshot" "failed to back up previous unit"
		fi
	fi
	if [ -f "$_cand_dropin" ]; then
		DROPIN_MODIFIED=1
		if [ -f "$_live_dropin" ]; then
			PREV_HAD_DROPIN=1
			if ! atomic_copy "$_live_dropin" "${_snap_tmp}/override.conf.prev" 0644; then
				rm -rf "$_snap_tmp"
				fail "snapshot" "failed to back up previous drop-in"
			fi
		fi
	fi
	if [ "$PREV_HAD_UNIT" = "1" ]; then
		if "$SYSTEMCTL" is-active --quiet "$_service" >/dev/null 2>&1; then
			PREV_WAS_ACTIVE=1
		fi
		if "$SYSTEMCTL" is-enabled --quiet "$_service" >/dev/null 2>&1; then
			PREV_WAS_ENABLED=1
		fi
	fi
	if ! write_rollback_meta "${_snap_tmp}/meta" || ! publish_snapshot "$_snap_tmp" "$_rollback_dir"; then
		rm -rf "$_snap_tmp"
		fail "snapshot" "failed to publish rollback snapshot"
	fi

	DID_ENABLE=0
	DID_START=0

	_abort_and_rollback() {
		# From here on neither a signal nor a closed terminal may stop the restore or
		# start a second one. Commands started below inherit the ignored signals.
		trap '' INT HUP TERM PIPE
		_failed_step=$1
		_reason=$2
		if restore_snapshot "$_norm_root" "$_prefix" "$_unit_dir" "$_service" "$_rollback_dir" "$DID_ENABLE" "$DID_START"; then
			if [ "$PREV_HAD_BIN" = "1" ] || [ "$PREV_HAD_UNIT" = "1" ]; then
				printf 'deploy: activation failed at step=%s for version=%s commit=%s (%s); rolled back to version=%s commit=%s\n' \
					"$_failed_step" "$_cand_ver" "$_cand_com" "$_reason" "${PREV_VERSION:-unknown}" "${PREV_COMMIT:-unknown}" >&2
			else
				printf 'deploy: activation failed at step=%s for version=%s commit=%s (%s); cleaned up partial clean install\n' \
					"$_failed_step" "$_cand_ver" "$_cand_com" "$_reason" >&2
			fi
		else
			printf 'deploy: activation failed at step=%s for version=%s commit=%s (%s); rollback encountered errors\n' \
				"$_failed_step" "$_cand_ver" "$_cand_com" "$_reason" >&2
		fi
		exit 1
	}

	# The shell runs this only after the current foreground command ends. _tmp is the
	# partial copy of an interrupted atomic_copy.
	trap 'rm -f "${_tmp:-}"; _abort_and_rollback "signal" "interrupted"' INT HUP TERM
	trap '' PIPE

	# Atomically swap staged files into place.
	if ! atomic_copy "$_cand_bin" "$_live_bin" 0755; then
		_abort_and_rollback "install-binary" "atomic binary install failed"
	fi
	if ! atomic_copy "$_cand_unit" "$_live_unit" 0644; then
		_abort_and_rollback "install-unit" "atomic unit install failed"
	fi
	if [ -f "$_cand_dropin" ]; then
		if ! atomic_copy "$_cand_dropin" "$_live_dropin" 0644; then
			_abort_and_rollback "install-dropin" "atomic drop-in install failed"
		fi
	fi

	# Verify installed binary version/commit before reload/restart.
	if ! read_binary_version "$_live_bin"; then
		_abort_and_rollback "verify-version" "$READ_ERR"
	fi
	if ! check_expected_version "$PARSED_VERSION" "$PARSED_COMMIT" "$_cand_ver" "$_cand_com"; then
		_abort_and_rollback "verify-version" "$READ_ERR"
	fi

	# Enable with --no-reload first, then strictly ONE daemon-reload and ONE restart.
	# DID_ENABLE is set first, so an interrupted enable is undone as well.
	DID_ENABLE=1
	if ! "$SYSTEMCTL" enable --no-reload "$_service"; then
		DID_ENABLE=0
		_abort_and_rollback "enable" "systemctl enable --no-reload $_service failed"
	fi
	if ! "$SYSTEMCTL" daemon-reload; then
		_abort_and_rollback "daemon-reload" "systemctl daemon-reload failed"
	fi
	DID_START=1
	if ! "$SYSTEMCTL" restart "$_service"; then
		_abort_and_rollback "restart" "systemctl restart $_service failed"
	fi

	# Verify service health and listener readiness against the intended deployment.
	if ! "$SYSTEMCTL" is-active --quiet "$_service"; then
		_abort_and_rollback "health-active" "$_service is not active after restart"
	fi
	_has_health=0
	[ -n "$_health_cmd" ] && _has_health=1
	if ! verify_readiness "$_cand_listen" "$_service" "$_norm_root" "$_has_health"; then
		_abort_and_rollback "readiness" "service listener readiness check failed for $_cand_listen"
	fi
	if [ -n "$_health_cmd" ]; then
		if ! SCRIBE_LISTEN_ADDR="$_cand_listen" sh -c "$_health_cmd"; then
			_abort_and_rollback "health-check" "health check command failed"
		fi
	fi

	trap - INT HUP TERM PIPE
	printf 'activated scribe %s (%s) (service=%s prefix=%s)\n' "$_cand_ver" "$_cand_com" "$_service" "$_prefix"
}

cmd_rollback() {
	_root="/"
	_prefix="/usr/local"
	_unit_dir="/etc/systemd/system"
	_service="scribe.service"
	_rollback_dir=""
	_health_cmd=""

	while [ $# -gt 0 ]; do
		case "$1" in
			--root) _root=$2; shift 2 ;;
			--prefix) _prefix=$2; shift 2 ;;
			--unit-dir) _unit_dir=$2; shift 2 ;;
			--service) _service=$2; shift 2 ;;
			--rollback-dir) _rollback_dir=$2; shift 2 ;;
			--health-check) _health_cmd=$2; shift 2 ;;
			*) fail "rollback" "unknown argument: $1" ;;
		esac
	done

	_prefix=$(normalize_abs_dir "PREFIX" "$_prefix")
	_unit_dir=$(normalize_abs_dir "SYSTEMD_UNIT_DIR" "$_unit_dir")
	validate_service_name "$_service"
	_norm_root=$(normalize_root "$_root")
	if [ -z "$_rollback_dir" ]; then
		_rollback_dir="${_norm_root}${_prefix}/lib/scribe/rollback"
	fi

	if ! read_rollback_meta "${_rollback_dir}/meta"; then
		fail "rollback" "no rollback snapshot found in $_rollback_dir"
	fi
	if [ "$PREV_HAD_BIN" != "1" ] || [ "$PREV_HAD_UNIT" != "1" ]; then
		fail "rollback" "snapshot in $_rollback_dir does not contain a previous binary and unit to restore"
	fi

	# Restore files and systemd state; if service was previously inactive, stop current release.
	_cur_active=0
	if "$SYSTEMCTL" is-active --quiet "$_service" >/dev/null 2>&1; then
		_cur_active=1
	fi
	if ! restore_snapshot "$_norm_root" "$_prefix" "$_unit_dir" "$_service" "$_rollback_dir" "1" "$_cur_active"; then
		fail "rollback" "failed to restore previous deployment (version=${PREV_VERSION:-unknown} commit=${PREV_COMMIT:-unknown})"
	fi

	_live_bin="${_norm_root}${_prefix}/bin/scribe"
	if ! read_binary_version "$_live_bin"; then
		fail "rollback-verify" "$READ_ERR"
	fi
	if ! check_expected_version "$PARSED_VERSION" "$PARSED_COMMIT" "$PREV_VERSION" "$PREV_COMMIT"; then
		fail "rollback-verify" "$READ_ERR"
	fi
	if [ "$PREV_WAS_ACTIVE" = "1" ] && [ -n "$_health_cmd" ]; then
		if ! sh -c "$_health_cmd"; then
			fail "rollback-health" "health check failed after rollback to version=$PREV_VERSION commit=$PREV_COMMIT"
		fi
	fi

	printf 'rolled back scribe to %s (%s) (service=%s prefix=%s)\n' "$PARSED_VERSION" "$PARSED_COMMIT" "$_service" "$_prefix"
}

[ $# -ge 1 ] || fail "usage" "expected subcommand: install-bin, stage, validate, activate, or rollback"
_cmd=$1
shift
case "$_cmd" in
	install-bin) cmd_install_bin "$@" ;;
	stage) cmd_stage "$@" ;;
	validate) cmd_validate "$@" ;;
	activate) cmd_activate "$@" ;;
	rollback) cmd_rollback "$@" ;;
	*) fail "usage" "unknown subcommand: $_cmd (expected install-bin, stage, validate, activate, or rollback)" ;;
esac
