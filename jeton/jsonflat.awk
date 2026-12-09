# jsonflat.awk — JSON -> one line per scalar leaf (busybox awk, line-oriented, no jq).
# Output (TAB-separated):  path  line  col_start  col_end  kind  value
#   path  = keys/indexes joined by "/" (e.g. outbounds/12/tls/reality/public_key)
#   line  = 1-based input line of the scalar; col_start..col_end = 1-based inclusive
#           columns of the RAW token (for strings: the content between the quotes)
#   kind  = s (string) | n (number/true/false/null)
#   value = raw token text (strings stay JSON-escaped, quotes stripped)
# Exit 1 on malformed input (unbalanced, string across lines, trailing garbage).
# Keys/values containing TAB are impossible in valid JSON strings (must be \t-escaped).
# Used by sub-rotate.sh: splice-edit by coordinates, then re-flatten to prove that only
# the intended leaves changed.

function cur_path(   p, i) {
	p = ""
	for (i = 1; i <= depth; i++) {
		if (i > 1) p = p "/"
		p = p (KIND[i] == "a" ? IDX[i] : KEY[i])
	}
	return p
}
function emit(kind, val, ln, cs, ce,   p) {
	p = cur_path()
	printf "%s\t%d\t%d\t%d\t%s\t%s\n", p, ln, cs, ce, kind, val
}
function after_value() {
	if (depth > 0) COMMA[depth] = 0
	if (depth > 0 && KIND[depth] == "o") EXPECT[depth] = "comma_or_end"
	if (depth > 0 && KIND[depth] == "a") EXPECT[depth] = "comma_or_end"
	if (depth == 0) done = 1
}
BEGIN { depth = 0; done = 0; bad = 0 }
{
	line = $0
	sub(/\r$/, "", line)
	n = length(line)
	i = 1
	while (i <= n) {
		c = substr(line, i, 1)
		if (c == " " || c == "\t") { i++; continue }
		if (done) { bad = 1; exit 1 }
		if (c == "\"") {
			# scan string token on this line
			j = i + 1
			while (j <= n) {
				d = substr(line, j, 1)
				if (d == "\\") { j += 2; continue }
				if (d == "\"") break
				j++
			}
			if (j > n) { bad = 1; exit 1 }
			tok = substr(line, i + 1, j - i - 1)
			if (depth > 0 && KIND[depth] == "o" && EXPECT[depth] == "key") {
				KEY[depth] = tok
				COMMA[depth] = 0
				EXPECT[depth] = "colon"
			} else {
				if (depth > 0 && KIND[depth] == "o" && EXPECT[depth] != "value") { bad = 1; exit 1 }
				if (depth > 0 && KIND[depth] == "a" && EXPECT[depth] != "value" && EXPECT[depth] != "first") { bad = 1; exit 1 }
				emit("s", tok, NR, i + 1, j - 1)
				after_value()
			}
			i = j + 1
			continue
		}
		if (c == ":") {
			if (depth == 0 || KIND[depth] != "o" || EXPECT[depth] != "colon") { bad = 1; exit 1 }
			EXPECT[depth] = "value"; i++; continue
		}
		if (c == ",") {
			if (depth == 0 || EXPECT[depth] != "comma_or_end") { bad = 1; exit 1 }
			if (KIND[depth] == "o") EXPECT[depth] = "key"
			else { IDX[depth]++; EXPECT[depth] = "value" }
			COMMA[depth] = 1
			i++; continue
		}
		if (c == "{" || c == "[") {
			if (depth > 0 && KIND[depth] == "o" && EXPECT[depth] != "value") { bad = 1; exit 1 }
			if (depth > 0 && KIND[depth] == "a" && EXPECT[depth] != "value" && EXPECT[depth] != "first") { bad = 1; exit 1 }
			depth++
			COMMA[depth] = 0
			if (c == "{") { KIND[depth] = "o"; EXPECT[depth] = "key"; KEY[depth] = "" }
			else { KIND[depth] = "a"; EXPECT[depth] = "first"; IDX[depth] = 0 }
			i++; continue
		}
		if (c == "}" || c == "]") {
			if (depth == 0) { bad = 1; exit 1 }
			if (c == "}" && KIND[depth] != "o") { bad = 1; exit 1 }
			if (c == "]" && KIND[depth] != "a") { bad = 1; exit 1 }
			# empty containers are fine; a dangling comma or a missing value is not
			if (COMMA[depth] || EXPECT[depth] == "colon" || (KIND[depth] == "o" && EXPECT[depth] == "value")) { bad = 1; exit 1 }
			depth--
			after_value()
			i++; continue
		}
		# bare scalar: number / true / false / null
		j = i
		while (j <= n) {
			d = substr(line, j, 1)
			if (d == "," || d == "}" || d == "]" || d == " " || d == "\t") break
			j++
		}
		tok = substr(line, i, j - i)
		if (tok !~ /^(-?[0-9][0-9.eE+-]*|true|false|null)$/) { bad = 1; exit 1 }
		if (depth > 0 && KIND[depth] == "o" && EXPECT[depth] != "value") { bad = 1; exit 1 }
		if (depth > 0 && KIND[depth] == "a" && EXPECT[depth] != "value" && EXPECT[depth] != "first") { bad = 1; exit 1 }
		emit("n", tok, NR, i, j - 1)
		after_value()
		i = j
	}
}
END { if (bad || depth != 0 || !done) exit 1 }
