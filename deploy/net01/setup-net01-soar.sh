#!/bin/bash
# NET01: cho ORCH01 (va chi ORCH01) goi dung mot lenh soar-block. Khong chan IP nao.
#   sudo bash setup-net01-soar.sh --check
#   sudo bash setup-net01-soar.sh 'ssh-ed25519 AAAA... soar@orch01'   (khoa cong khai, setup-orch01.sh in ra)
set -euo pipefail
cd /
BIN=/usr/local/sbin/soar-block; SHA=50a4a71cbdc9607831bea3cf15438866f1b2ff21dacef56d001263f5c142c9ff
SUDOERS=/etc/sudoers.d/soar; AK=/home/soar/.ssh/authorized_keys
RULE='soar ALL=(root) NOPASSWD: /usr/local/sbin/soar-block'
LIMITS='from="10.10.30.20",command="sudo /usr/local/sbin/soar-block $SSH_ORIGINAL_COMMAND",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding'

check() {
  echo "soar-block:      $(echo "$SHA  $BIN" | sha256sum -c --status 2>/dev/null && echo 'dung ban moi' || echo 'SAI BAN')"
  echo "set blocked:     $(nft list set inet filter blocked 2>/dev/null | grep -q timeout && echo 'co, co timeout' || echo 'THIEU')"
  echo "luat dung set:   $(nft list chain inet filter forward 2>/dev/null | grep -c '@blocked' || true) dong (can 2)"
  echo "IP dang bi chan: $(nft list set inet filter blocked 2>/dev/null | grep -oE '10(\.[0-9]+){3}' | tr '\n' ' ')"
  echo "user soar:       $(id -u soar 2>/dev/null || echo 'CHUA CO')"
  echo "sudoers:         $([ -f $SUDOERS ] && { grep -qxF "$RULE" $SUDOERS && [ "$(grep -cvE '^\s*(#|$)' $SUDOERS)" = 1 ] && echo dung || echo 'KHAC MAU'; } || echo 'CHUA CO')"
  echo "khoa gioi han:   $([ -f $AK ] && grep -cF "$LIMITS ssh-ed25519 " $AK || true) (can 1)"
  echo "khoa khac:       $([ -f $AK ] && grep -vF "$LIMITS ssh-ed25519 " $AK | grep -c 'ssh-' || true) (can 0)"
  echo "sshd gioi han:   $(sshd -T 2>/dev/null | grep -iE '^(allowusers|allowgroups|denyusers) ' | tr '\n' ' ' || true)"
  [ -f $SUDOERS ] && id soar >/dev/null 2>&1 && echo "thu IP bao ve:   $(sudo -u soar sudo -n $BIN block-ip 10.10.10.10 2>&1 || true)"
  return 0
}
[ "$(id -u)" = 0 ] || { echo "Hay chay bang sudo"; exit 1; }
hostname -I | grep -qw 10.10.30.254 || { echo "DUNG: day khong phai NET01"; exit 1; }
[ "${1:-}" = "--check" ] && { check; exit 0; }
KEY_RE='(^| )ssh-ed25519 (AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/=]{44,60})( |$)'
[[ $# -eq 1 && "$1" =~ $KEY_RE ]] || { echo "Can dung mot tham so: khoa cong khai ssh-ed25519 cua ORCH01, dat trong nhay don"; exit 1; }
KEY="${BASH_REMATCH[2]}"; LINE="$LIMITS ssh-ed25519 $KEY soar@orch01"
echo "$SHA  $BIN" | sha256sum -c --status || { echo "DUNG: $BIN khong phai ban da kiem thu"; exit 1; }
nft list set inet filter blocked >/dev/null || { echo "DUNG: thieu set blocked"; exit 1; }

id soar >/dev/null 2>&1 || useradd -m -s /bin/bash soar
t=$(mktemp); echo "$RULE" > "$t"; visudo -cqf "$t"
if [ -f $SUDOERS ] && ! cmp -s "$t" $SUDOERS; then cp -p $SUDOERS "/root/sudoers-soar.bak-$(date +%s)"; echo "Da luu sudoers cu vao /root"; fi
install -o root -g root -m 440 "$t" $SUDOERS; rm -f "$t"
install -d -o soar -g soar -m 700 /home/soar/.ssh
if [ -f $AK ]; then cp -p $AK "$AK.bak"; else install -o soar -g soar -m 600 /dev/null $AK; fi
t=$(mktemp); { grep -vF "$KEY" $AK || true; echo "$LINE"; } > "$t"; install -o soar -g soar -m 600 "$t" $AK; rm -f "$t"
check; echo "XONG NET01"
