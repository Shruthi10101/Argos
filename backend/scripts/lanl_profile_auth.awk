# Pass 1 over LANL auth.txt: counts, time range, order, field shape, hourly index, and the lines
# at red-team timestamps (for label qualification). Input: redteam.txt then auth.txt (stdin).
BEGIN { FS = "," }
FNR == NR { rt[$1] = 1; next }
{
  n++; bytes += length($0) + 1; t = $1 + 0
  if (n == 1) { tmin = t; prev = t }
  if (t < prev) ooo++
  prev = t
  if (t > tmax) tmax = t
  if (t < tmin) tmin = t
  if (NF != 9) badnf++
  if ($8 == "LogOn") logon++
  h = int(t / 3600)
  hc[h]++
  if (!(h in hfirst)) hfirst[h] = n
  if (length($0) + 1 > maxlen) maxlen = length($0) + 1
  if ($1 in rt) print > RTOUT
}
END {
  printf "lines %d\nbytes %d\ntime_min %d\ntime_max %d\nout_of_order %d\nnot_9_fields %d\nlogon_lines %d\nmax_line_bytes %d\n", n, bytes, tmin, tmax, ooo, badnf, logon, maxlen
  for (h in hc) printf "hour %d %d %d\n", h, hc[h], hfirst[h] > HOUROUT
}
