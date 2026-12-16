// SPDX-License-Identifier: GPL-2.0-only
/* Minimal init for kernel-smoke.sh. All traffic stays on the guest loopback. */
#include <arpa/inet.h>
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

static uint32_t read_be32(const unsigned char *p)
{
	uint32_t value;
	memcpy(&value, p, sizeof(value));
	return ntohl(value);
}

static void write_sysctl(const char *path, const char *value, int expected_error)
{
	int fd = open(path, O_WRONLY);
	ssize_t written;

	assert(fd >= 0);
	written = write(fd, value, strlen(value));
	if (expected_error)
		assert(written == -1 && errno == expected_error);
	else
		assert(written == (ssize_t)strlen(value));
	close(fd);
}

static int counter(const char *name)
{
	FILE *stats = fopen("/proc/net/stat/ipt_netflow_snmp", "r");
	char line[128], key[32];
	int value;

	assert(stats);
	while (fgets(line, sizeof(line), stats)) {
		if (sscanf(line, "%31s %d", key, &value) == 2 && !strcmp(key, name)) {
			fclose(stats);
			return value;
		}
	}
	fclose(stats);
	return -1;
}

static void test_export(int collector, struct sockaddr_in dst, int version)
{
	char params[128];
	unsigned char packet[1500];
	const int mark = 1;
	unsigned int out_if = if_nametoindex("lo");
	int fd, i;
	ssize_t len;

	/* Limit accounting to our marked output and defer scans until the flush. */
	snprintf(params, sizeof(params), "protocol=%d hooks=8 hooks_mark=1 "
		 "hooks_mark_mask=1 hashsize=256 scan_min=10000", version);
	fd = open("/ipt_NETFLOW.ko", O_RDONLY);
	assert(fd >= 0);
	assert(syscall(SYS_finit_module, fd, params, 0) == 0);
	close(fd);

	if (access("/proc/sys/net/netflow/snmp-rules", F_OK) == 0) {
		write_sysctl("/proc/sys/net/netflow/snmp-rules", "lo:123", 0);
		out_if = 123;
	}
	for (i = 0; i < 2; ++i) {
		struct sockaddr_in src = dst;
		src.sin_port = htons(3000 + i);
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		assert(fd >= 0);
		assert(bind(fd, (struct sockaddr *)&src, sizeof(src)) == 0);
		assert(setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) == 0);
		assert(sendto(fd, "x", 1, 0, (struct sockaddr *)&dst, sizeof(dst)) == 1);
		close(fd);
		assert(recv(collector, packet, sizeof(packet), 0) == 1);
	}
	/* Invalid settings must leave the pending flows alone. */
	write_sysctl("/proc/sys/net/netflow/protocol", "bad", EINVAL);
	if (access("/proc/sys/net/netflow/sampler", F_OK) == 0)
		write_sysctl("/proc/sys/net/netflow/sampler", "random:1", EINVAL);
	write_sysctl("/proc/sys/net/netflow/hashsize", "257", 0);
	assert(counter("hashFlows") == 2);
	write_sysctl("/proc/sys/net/netflow/flush", "1", 0);

	len = recv(collector, packet, sizeof(packet), 0);
	assert(len >= 16 && packet[0] == 0 && packet[1] == version);
	assert(counter("hashFlows") == 0 && counter("outFlows") == 2);
	assert(counter("inPackets") == 2 && counter("lostFlows") == 0);
	if (version == 5 || version == 9)
		assert(read_be32(packet + 4) < 90000); /* guest uptime in ms */
	if (version == 5) {
		assert(len == 24 + 2 * 48 && packet[2] == 0 && packet[3] == 2);
		for (i = 0; i < 2; ++i) {
			const unsigned char *flow = packet + 24 + i * 48;
			assert((unsigned int)(flow[14] << 8 | flow[15]) == out_if);
			assert(read_be32(flow + 16) == 1);
			assert(read_be32(flow + 20) == 29); /* IPv4 + UDP + one byte */
			assert(read_be32(flow + 24) <= read_be32(flow + 28));
			assert(read_be32(flow + 28) <= read_be32(packet + 4));
		}
	} else if (version == 9) {
		/* Three templates, system info, one record per interface and
		 * two flows. Some kernels also create a sit0 interface. */
		struct if_nameindex *devices = if_nameindex();
		assert(devices);
		for (i = 0; devices[i].if_index; ++i)
			;
		if_freenameindex(devices);
		assert((packet[2] << 8 | packet[3]) == 6 + i);
	} else if (version == 10) {
		assert(len == (packet[2] << 8 | packet[3]));
	}
	assert(syscall(SYS_delete_module, "ipt_NETFLOW", O_NONBLOCK) == 0);
	printf("Received %zd bytes from protocol %d and unloaded module\n", len, version);
}

int main(void)
{
	struct ifreq lo = { .ifr_name = "lo" };
	struct timeval timeout = { .tv_sec = 5 };
	struct sockaddr_in dst = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
		.sin_port = htons(2055),
	};
	int collector;

	if (getpid() != 1)
		return 1;
	setbuf(stdout, NULL);
	assert(mount("proc", "/proc", "proc", 0, NULL) == 0);
	collector = socket(AF_INET, SOCK_DGRAM, 0);
	assert(collector >= 0);
	assert(ioctl(collector, SIOCGIFFLAGS, &lo) == 0);
	lo.ifr_flags |= IFF_UP;
	assert(ioctl(collector, SIOCSIFFLAGS, &lo) == 0);
	assert(bind(collector, (struct sockaddr *)&dst, sizeof(dst)) == 0);
	assert(setsockopt(collector, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
	test_export(collector, dst, 5);
	test_export(collector, dst, 9);
	test_export(collector, dst, 10);
	puts("NETFLOW smoke test passed");
	reboot(RB_AUTOBOOT);
	return 1;
}
