#!/bin/sh
set -eu
umask 077

# CDPATH=; keeps an inherited CDPATH from making `cd` print the resolved path.
script_dir=$(CDPATH=; cd -- "$(dirname -- "$0")" && pwd)
work=$(realpath "$2")
action=$1
kernel=$(uname -r)

if [ "$action" = prepare ]; then
    root="$work/initramfs"
    for directory in bootstrap dev proc sys tmp run usr lib lib64 stage var/swarm etc; do mkdir -p "$root/$directory"; done
    chmod 0755 "$root" "$root/var"
    cp /usr/bin/busybox "$root/bootstrap/busybox"
    for library in $(ldd /usr/bin/busybox | awk '/=> \// {print $3} /^\s*\/lib64\// {print $1}'); do
        cp -L "$library" "$root/bootstrap/"
    done
    cp -L /lib64/ld-linux-x86-64.so.2 "$root/bootstrap/"
    ln -sf /bootstrap/ld-linux-x86-64.so.2 "$root/lib64/ld-linux-x86-64.so.2"
    ldd /usr/bin/busybox | awk '/=> \// {print $3}' | while read -r library; do
        mkdir -p "$root$(dirname "$library")"
        ln -sf "/bootstrap/$(basename "$library")" "$root$library"
    done
    ln -sf usr/bin "$root/bin"
    ln -sf usr/sbin "$root/sbin"
    modules=$(/usr/sbin/modprobe --show-depends virtio_net 2>/dev/null)
    for driver in virtio_blk ext4 9pnet_virtio 9p; do
        modules=$(printf '%s\n%s\n' "$modules" "$(/usr/sbin/modprobe --show-depends "$driver")")
    done
    printf '%s\n' "$modules" | awk '$1 == "insmod" && !seen[$2]++ {print $2}' |
    while IFS= read -r module; do
        name=$(basename "$module" .xz)
        xz -dc "$module" > "$root/bootstrap/$name"
        printf '%s\n' "$name"
    done > "$root/bootstrap/modules"
    cp "$script_dir/lab-guest.py" "$root/bootstrap/guest.py"
    cat > "$root/init" <<'INIT'
#!/bootstrap/busybox sh
set -eu
bb=/bootstrap/busybox
$bb mount -t devtmpfs none /dev
$bb mount -t proc none /proc
$bb mount -t sysfs none /sys
$bb mkdir -p /dev/pts
$bb mount -t devpts devpts /dev/pts -o ptmxmode=0666
$bb ln -sf pts/ptmx /dev/ptmx
$bb mount -t tmpfs -o mode=1777 tmpfs /tmp
while IFS= read -r name; do $bb insmod "/bootstrap/$name"; done < /bootstrap/modules
$bb mount -t 9p -o trans=virtio,version=9p2000.L,ro runtime /usr
$bb rm -rf /lib /lib64
/bootstrap/ld-linux-x86-64.so.2 --library-path /bootstrap "$bb" ln -s usr/lib /lib
/bootstrap/ld-linux-x86-64.so.2 --library-path /bootstrap "$bb" ln -s usr/lib64 /lib64
for word in $($bb cat /proc/cmdline); do
    case "$word" in swarm_ip=*) ip=${word#*=} ;; swarm_name=*) name=${word#*=} ;; esac
done
$bb hostname "$name"
$bb ip link set lo up
$bb ip link set eth0 up
$bb ip addr add "$ip/24" dev eth0
$bb mount -t ext4 /dev/vda /var/swarm
$bb mount -t 9p -o trans=virtio,version=9p2000.L,ro stage /stage
$bb cp -an /stage/. /var/swarm/
exec /usr/bin/python3 -B /bootstrap/guest.py
INIT
    chmod 700 "$root/init"
    (cd "$root" && find . -print0 | cpio --null -o --format=newc --quiet) | gzip -1 > "$work/boot.cpio.gz"
    exit
fi

[ "$action" = start ] || exit 2
node=$3
socket_dir=$4
octet=$5
network_port=$6
disk="$work/$node/disk.img"
[ -d "$work/$node/stage" ] || exit 2
if [ ! -f "$disk" ]; then
    truncate -s 48M "$disk"
    /usr/sbin/mke2fs -q -t ext4 -F "$disk"
fi
[ ! -S "$socket_dir/$node.qmp" ] || { echo "$node already running" >&2; exit 2; }
exec qemu-system-x86_64 -name "Private Swarm Lab $node" -machine q35,accel=kvm -cpu host \
    -m 192M -smp 1 -nodefaults -display none -monitor none -no-reboot -daemonize \
    -kernel "/boot/vmlinuz-$kernel" -initrd "$work/boot.cpio.gz" \
    -append "console=ttyS0 quiet loglevel=4 rdinit=/init swarm_ip=10.77.48.$octet swarm_name=$node" \
    -serial "file:$work/$node/console.log" \
    -chardev "socket,id=control,path=$socket_dir/$node.serial,server=on,wait=off" -serial chardev:control \
    -qmp "unix:$socket_dir/$node.qmp,server=on,wait=off" \
    -drive "if=virtio,file=$disk,format=raw" \
    -virtfs "local,path=/usr,mount_tag=runtime,security_model=none,readonly=on" \
    -virtfs "local,path=$work/$node/stage,mount_tag=stage,security_model=none,readonly=on" \
    -netdev "socket,id=lan,mcast=239.255.194.81:$network_port,localaddr=127.0.0.1" \
    -device "virtio-net-pci,netdev=lan,mac=52:54:00:77:48:$octet"
