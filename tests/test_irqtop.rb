#!/usr/bin/env ruby
# SPDX-License-Identifier: GPL-2.0-only
require 'getoptlong'

source = File.read(File.expand_path('../irqtop', __dir__))
def check(condition)
  raise 'irqtop regression' unless condition
end
%w[read_table read_affinity get_rps calc_rps ethtool_grab_stat eth_delta e_queue_stat
   e_queue_stat_err e_dev_stat e_dev_stat_sum].each do |name|
  eval(source[/^def #{name}[^\n]*\n.*?^end$/m], TOPLEVEL_BINDING)
end
IO.singleton_class.prepend(Module.new do
  def read(path, *args, **kwargs)
    return "00000001,00000000,ffffffff\n" if path.end_with?('/smp_affinity')
    return "00000000,80000000,00000001\n" if path.end_with?('rps_cpus')
    return "00000001,00000000,00000000\n" if path.end_with?('xps_cpus')
    super
  end

  def readlines(path, *args, **kwargs)
    return [" CPU0 CPU1\n", " 1: 3 4 timer\n", " 8: 0 2 rtc\n", "\n"] if path == '/proc/interrupts'
    return [" CPU0 CPU1\n", " HI: 5 6\n"] if path == '/proc/softirqs'
    super
  end

  def popen(cmd, **kwargs)
    return "rx_packets: 8\nrx_queue_0_packets: 5\nrx_queue_0_errors: 3\n" if cmd == ['ethtool', '-S', 'eth0']
    super
  end
end)
Dir.singleton_class.prepend(Module.new do
  def glob(path, *args, **kwargs)
    return ['/proc/irq/7/smp_affinity'] if path == '/proc/irq/*/smp_affinity'
    super
  end
end)
@stats = []
@irqs = []
read_table('i', '/proc/interrupts')
read_table('s', '/proc/softirqs')
check(@stats.map(&:first) == [3, 4, 0, 2, 5, 6])
check(@irqs.map { |tag, irq, _| [tag, irq] } == [['i', '1'], ['i', '8'], ['s', 'HI']])
read_table('i', File::NULL)
read_table('s', '/proc/softirqs')
check(@icpus == %w[CPU0 CPU1])

read_affinity
check(@aff[7] == (1 << 64) + (1 << 32) - 1)
@showrps = true
@devlist = ['eth0']
@devre = Regexp.union(@devlist)
get_rps('eth0-rx-tx-0')
check(calc_rps(0) == '+')
check(calc_rps(31) == ' ')
check(calc_rps(63) == '+')
check(calc_rps(64) == '-')
puts 'irqtop CPU affinity checks passed'

@est = Hash.new { |h, k| h[k] = Hash.new(&h.default_proc) }
@esto = Hash.new(&@est.default_proc)
@edt = 0.5
ethtool_grab_stat('eth0')
check(e_dev_stat('eth0', 'rx_packets', 'rx').nil?)
check(e_queue_stat('eth0', 'tx', '0', 'packets').nil?)
check(e_queue_stat_err('eth0', 'rx', '0').empty?)
@esto['eth0']['rx_packets'] = 4
@esto['eth0']['rx']['0']['packets'] = 2
@esto['eth0']['rx']['0']['errors'] = 1
@est['eth0']['rx_errors'] = 9
@esto['eth0']['rx_errors'] = 6
@est['eth0']['tx_errors'] = 2
check(e_dev_stat('eth0', 'rx_packets', 'rx') == 'rx:8')
check(e_queue_stat('eth0', 'rx', '0', 'packets') == 'rx:6')
check(e_queue_stat_err('eth0', 'rx', '0') == ['rx_errors:2'])
check(e_dev_stat_sum('eth0', /_err/, 'err') == 'err:3')
@edt = 0.0
check(e_dev_stat('eth0', 'rx_packets', 'rx').nil?)
check(e_queue_stat('eth0', 'rx', '0', 'packets').nil?)
puts 'irqtop interrupt table and Ethernet counter checks passed'

%w[calc_speed calc_cpu].each do |name|
  eval(source[/^def #{name}[^\n]*\n.*?^end$/m], TOPLEVEL_BINDING)
end
@hstats = [[1, 'i', '7', 'CPU0', 'test']]
@stats = [[4, 'i', '7', 'CPU0', 'test']]
@dt = 0.0
calc_speed
check(@s[0][0] == 0.0 && @t['CPU0'] == 0.0)
@dt = 0.5
calc_speed
check(@s[0][0] == 6.0)
@hcstat = {'cpu0' => [0] * 7}
@cstat = {'cpu0' => [0] * 7}
calc_cpu
check(@cBusy['CPU0'] == 0 && @cHIrq['CPU0'] == 0 && @cSIrq['CPU0'] == 0)
@cstat = {'cpu0' => [2, 0, 1, 5, 1, 1, 0], 'cpu1' => [1] * 7}
calc_cpu
check(@cBusy['CPU0'] == 40.0 && @cHIrq['CPU0'] == 10.0 && @cBusy['CPU1'] == 0)
options = source[source.index('@imode =')...source.index('def read_table')]
%w[-e --eth --pps].each do |option|
  @pps = false
  ARGV.replace([option])
  eval(options, TOPLEVEL_BINDING)
  check(@pps)
end
[[[], 5], [['-d', '0.5'], 0.5], [['0.25'], 0.25], [['-d', '1.25', '3'], 1.25]].each do |args, expected|
  @delay = nil
  ARGV.replace(args)
  eval(options, TOPLEVEL_BINDING)
  check(@delay == expected)
end
%w[0 -1 garbage 1e999].each do |bad|
  @delay = nil
  ARGV.replace(['-d', bad])
  begin
    eval(options, TOPLEVEL_BINDING)
    raise 'invalid delay accepted'
  rescue SystemExit => e
    check(!e.success?)
  end
end
puts 'irqtop fractional delay and zero interval checks passed'
