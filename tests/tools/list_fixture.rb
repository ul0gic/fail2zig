# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Writes a deterministic block list file of canonical IPv4 and IPv6 hosts and ranges for load tests.
# Holds: One seed and one set of counts give the same bytes, every entry is distinct with zero host bits, and no file is overwritten.

require "digest"
require "set"

USAGE = <<~TEXT
  usage: ruby list_fixture.rb <out> hosts4=N hosts6=N nets4=N nets6=N nested=N seed=N [format=lines|csv|json] [wide=N]
    hostsN  distinct host addresses of the family
    netsN   distinct ranges of the family that contain no other generated range: IPv4 /12 to /31, IPv6 /29 to /127
    nested  further ranges, each strictly inside one netsN range of its family, split between the families as nets4 to nets6
    wide    further ranges wider than a list entry may be: IPv4 /8 to /11, IPv6 /20 to /28, the odd one IPv4
    seed    any integer; the same seed and counts give a byte-identical file
    format  lines (default), csv ("entry",n per line, no header) or json (one array, one string per line)
  Entries are written in shuffled order; the file holds hosts4+hosts6+nets4+nets6+nested+wide entries.
  IPv4 entries lie in 1.0.0.0 to 223.255.255.255 outside 10/8, 100/8, 127/8, 169/8, 172/8, 192/8 and 198/8;
  IPv6 hosts lie in 2400::/7 and IPv6 ranges in 2600::/7, so no entry covers a private, loopback, link-local or lab address.
  The output must not exist. Prints the counts written as key=value, then the file's lines, bytes and SHA-256.
TEXT

# Does:  The splitmix64 generator, so the bytes depend on the seed alone and never on the Ruby build.
class SplitMix
  MASK = 0xFFFF_FFFF_FFFF_FFFF

  def initialize(seed)
    @state = seed & MASK
  end

  # Why: Constants of splitmix64 as published by Steele, Lea and Flood, "Fast splittable pseudorandom number generators" (OOPSLA 2014).
  def next64
    @state = (@state + 0x9E37_79B9_7F4A_7C15) & MASK
    z = @state
    z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & MASK
    z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & MASK
    z ^ (z >> 31)
  end

  # Why: Drawing 64 bits more than the bound needs keeps the modulo bias below 2**-64.
  def below(bound)
    raise ArgumentError, "empty range" unless bound.positive?
    value = 0
    ((bound.bit_length + 64 + 63) / 64).times { value = (value << 64) | next64 }
    value % bound
  end
end

Family = Struct.new(:width, :limit, :net_weights, :wide_prefixes, :nest_span, :net_regions, :host_regions)

# Why: A spread with most ranges at /24 and few near the /12 limit keeps a million ranges inside the IPv4 space this tool uses.
V4_WEIGHTS = { 12 => 1, 13 => 1, 14 => 2, 15 => 4, 16 => 12, 17 => 20, 18 => 40, 19 => 80, 20 => 160, 21 => 300, 22 => 600,
               23 => 900, 24 => 4000, 25 => 400, 26 => 500, 27 => 500, 28 => 600, 29 => 700, 30 => 700, 31 => 480 }.freeze
V6_WEIGHTS = { 29 => 1, 30 => 1, 31 => 2, 32 => 200, 33 => 20, 36 => 20, 40 => 50, 44 => 50, 48 => 2000, 52 => 100, 56 => 1500,
               60 => 300, 64 => 4000, 80 => 200, 96 => 300, 112 => 300, 120 => 300, 124 => 300, 126 => 200, 127 => 156 }.freeze
V4_OCTETS = ((1..223).to_a - [10, 100, 127, 169, 172, 192, 198]).freeze
V4_NETS = V4_OCTETS.each_with_index.reject { |_, i| (i % 3) == 2 }.map { |octet, _| [octet << 24, 1 << 24] }.freeze
V4_HOSTS = V4_OCTETS.each_with_index.select { |_, i| (i % 3) == 2 }.map { |octet, _| [octet << 24, 1 << 24] }.freeze
V6_NETS = [[0x2600 << 112, 1 << 121]].freeze
V6_HOSTS = [[0x2400 << 112, 1 << 121]].freeze

FAMILIES = {
  4 => Family.new(32, 12, V4_WEIGHTS, (8..11).to_a, 8, V4_NETS, V4_HOSTS),
  6 => Family.new(128, 29, V6_WEIGHTS, (20..28).to_a, 16, V6_NETS, V6_HOSTS)
}.freeze

def fail_usage(message)
  warn "error: #{message}"
  warn USAGE
  exit 2
end

def weighted(rng, weights)
  pick = rng.below(weights.values.sum)
  weights.each do |prefix, weight|
    return prefix if pick < weight
    pick -= weight
  end
  raise "unreachable weight"
end

# Does:  Places disjoint aligned blocks in descending size along the regions laid end to end, with random gaps that spread them out.
# Holds: Every region has one size that each block divides, so a block aligned in the joined space never crosses a region.
def place_ranges(rng, family, prefixes)
  ordered = prefixes.each_with_index.sort_by { |prefix, index| [prefix, index] }.map(&:first)
  sizes = ordered.map { |prefix| 1 << (family.width - prefix) }
  region_size = family.net_regions.first[1]
  space = region_size * family.net_regions.size
  needed = sizes.sum
  raise "the ranges need #{needed} addresses and the space holds #{space}" if needed > space

  mean_gap = (space - needed) / (2 * [ordered.size, 1].max)
  cursor = 0
  ordered.zip(sizes).map do |prefix, size|
    cursor += rng.below((2 * mean_gap) + 1)
    cursor = (cursor + size - 1) & ~(size - 1)
    raise "the ranges do not fit; lower nets or wide" if cursor + size > space

    placed = [family.net_regions[cursor / region_size][0] + (cursor % region_size), prefix]
    cursor += size
    placed
  end
end

def place_hosts(rng, family, count)
  space = family.host_regions.sum { |_, size| size }
  raise "#{count} hosts do not fit in #{space} addresses" if count * 4 > space

  seen = Set.new
  hosts = []
  while hosts.size < count
    start, size = family.host_regions[rng.below(family.host_regions.size)]
    address = start + rng.below(size)
    hosts << address if seen.add?(address)
  end
  hosts
end

def place_nested(rng, family, nets, count)
  parents = nets.select { |_, prefix| prefix < family.width - 1 }
  raise "nested ranges need a range of the family narrower than /#{family.width - 1}" if count.positive? && parents.empty?

  seen = Set.new
  nested = []
  while nested.size < count
    address, prefix = parents[rng.below(parents.size)]
    inner = prefix + 1 + rng.below([family.nest_span, family.width - prefix - 1].min)
    candidate = [address + (rng.below(1 << (inner - prefix)) << (family.width - inner)), inner]
    nested << candidate if seen.add?(candidate)
  end
  nested
end

def v4_text(value)
  [24, 16, 8, 0].map { |shift| (value >> shift) & 0xff }.join(".")
end

# Why: Only the first longest run of two or more zero groups becomes "::" and hex digits are lowercase (RFC 5952 section 4).
def v6_text(value)
  groups = Array.new(8) { |index| (value >> (112 - (16 * index))) & 0xffff }
  best_at = nil
  best_len = 1
  index = 0
  while index < 8
    if groups[index].zero?
      stop = index
      stop += 1 while stop < 8 && groups[stop].zero?
      if stop - index > best_len
        best_at = index
        best_len = stop - index
      end
      index = stop
    else
      index += 1
    end
  end
  hex = groups.map { |group| group.to_s(16) }
  return hex.join(":") if best_at.nil?

  "#{hex[0...best_at].join(':')}::#{hex[(best_at + best_len)..].join(':')}"
end

def entry_text(version, address, prefix)
  text = version == 4 ? v4_text(address) : v6_text(address)
  prefix == FAMILIES[version].width ? text : "#{text}/#{prefix}"
end

fail_usage("missing <out>") if ARGV.empty? || ARGV.first.include?("=")
out = ARGV.first
options = {}
ARGV.drop(1).each do |argument|
  key, value = argument.split("=", 2)
  fail_usage("not key=value: #{argument}") if value.nil?
  fail_usage("unknown key: #{key}") unless %w[hosts4 hosts6 nets4 nets6 nested seed format wide].include?(key)
  fail_usage("#{key} given twice") if options.key?(key)
  options[key] = value
end
%w[hosts4 hosts6 nets4 nets6 nested seed].each { |key| fail_usage("missing #{key}=N") unless options.key?(key) }
counts = {}
%w[hosts4 hosts6 nets4 nets6 nested wide].each do |key|
  text = options.fetch(key, "0")
  fail_usage("#{key} must be a whole number: #{text}") unless text.match?(/\A\d{1,9}\z/)
  counts[key] = Integer(text, 10)
end
fail_usage("seed must be an integer: #{options['seed']}") unless options["seed"].match?(/\A-?\d{1,20}\z/)
form = options.fetch("format", "lines")
fail_usage("format must be lines, csv or json") unless %w[lines csv json].include?(form)
nets_total = counts["nets4"] + counts["nets6"]
fail_usage("nested needs nets4 or nets6") if counts["nested"].positive? && nets_total.zero?
fail_usage("#{out} exists; this tool never replaces a file") if File.exist?(out) || File.symlink?(out)

rng = SplitMix.new(Integer(options["seed"], 10))
nested_v4 = nets_total.zero? ? 0 : counts["nested"] * counts["nets4"] / nets_total
split = { 4 => { nested: nested_v4, wide: (counts["wide"] + 1) / 2 },
          6 => { nested: counts["nested"] - nested_v4, wide: counts["wide"] / 2 } }
entries = []
written = Hash.new(0)
begin
  [4, 6].each do |version|
    family = FAMILIES[version]
    base = Array.new(counts["nets#{version}"]) { weighted(rng, family.net_weights) }
    wide = Array.new(split[version][:wide]) { family.wide_prefixes[rng.below(family.wide_prefixes.size)] }
    placed = place_ranges(rng, family, base + wide)
    nets = placed.select { |_, prefix| prefix >= family.limit }
    nested = place_nested(rng, family, nets, split[version][:nested])
    hosts = place_hosts(rng, family, counts["hosts#{version}"])
    written["hosts#{version}"] = hosts.size
    written["nets#{version}"] = nets.size
    written["nested#{version}"] = nested.size
    written["wide#{version}"] = placed.size - nets.size
    hosts.each { |address| entries << entry_text(version, address, family.width) }
    (placed + nested).each { |address, prefix| entries << entry_text(version, address, prefix) }
  end
rescue RuntimeError => e
  warn "error: #{e.message}"
  exit 1
end

(entries.size - 1).downto(1) do |index|
  other = rng.below(index + 1)
  entries[index], entries[other] = entries[other], entries[index]
end

digest = Digest::SHA256.new
bytes = 0
lines = 0
File.open(out, File::WRONLY | File::CREAT | File::EXCL, 0o644) do |file|
  emit = lambda do |text|
    file.write(text)
    digest.update(text)
    bytes += text.bytesize
    lines += 1
  end
  emit.call("[\n") if form == "json"
  entries.each_with_index do |entry, index|
    case form
    when "lines" then emit.call("#{entry}\n")
    when "csv" then emit.call("\"#{entry}\",#{index + 1}\n")
    else emit.call(index + 1 < entries.size ? "\"#{entry}\",\n" : "\"#{entry}\"\n")
    end
  end
  emit.call("]\n") if form == "json"
end

puts format("hosts4=%<h4>d hosts6=%<h6>d nets4=%<n4>d nets6=%<n6>d nested=%<n>d wide=%<w>d entries=%<e>d",
            h4: written["hosts4"], h6: written["hosts6"], n4: written["nets4"], n6: written["nets6"],
            n: written["nested4"] + written["nested6"], w: written["wide4"] + written["wide6"], e: entries.size)
puts format("nested4=%<n4>d nested6=%<n6>d wide4=%<w4>d wide6=%<w6>d lines=%<l>d bytes=%<b>d sha256=%<s>s",
            n4: written["nested4"], n6: written["nested6"], w4: written["wide4"], w6: written["wide6"],
            l: lines, b: bytes, s: digest.hexdigest)
