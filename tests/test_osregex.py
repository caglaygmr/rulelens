from rulelens.engine.osregex import OSMatch, OSRegex, compile_pattern


def test_osmatch_basics():
    assert OSMatch("invalid user").search("Invalid user admin from 1.2.3.4")  # harfe duyarsız
    assert OSMatch("^Accepted").search("Accepted password for x")
    assert not OSMatch("^Accepted").search("x Accepted")
    assert OSMatch("ssh2$").search("port 22 ssh2")
    assert OSMatch("foo|bar").search("xx bar")
    assert OSMatch("!foo").search("bar") and not OSMatch("!foo").search("foo")


def test_osregex_classes_and_dot():
    assert OSRegex(r"^\d+.\d+").search("192.168")
    assert not OSRegex(r"^\d+.\d+").search("192x168")  # '.' gerçek nokta
    assert OSRegex(r"a\.c").search("abc")              # '\.' herhangi karakter
    assert OSRegex(r"\w+@\w+").search("user@host")


def test_osregex_lazy_stops_at_next_token():
    # Web erişim logu decoder'ı: \.*[ ilk '[' görünce durmalı
    rx = OSRegex(r'^(\S+) \S+ \S+ \.*[\S+ \S\d+] "(\w+) (\S+) HTTP\S+" (\d+) ')
    line = '10.0.0.1 - - [22/Sep/2025:06:27:06 +0000] "GET /wp-content HTTP/1.1" 404 341 "-" "x"'
    assert rx.search(line).groups == ("10.0.0.1", "GET", "/wp-content", "404")


def test_osregex_no_backtracking():
    # Belgedeki örnek: \p* iki noktayı yuttuğu için tek ':' eşleşmez
    assert not OSRegex(r"^\p*\d*\s*\w*:").search(":")


def test_osregex_alternatives_and_escapes():
    rx = OSRegex(r"session opened for user|succeeded for|^+|^\S+ to ")
    assert rx.search("+ /dev/pts/1 www-data:jhall")
    assert OSRegex(r"a\|b").search("a|b")


def test_compile_pattern_types():
    assert compile_pattern("(?i)test", "pcre2").search("TEST")
    assert not compile_pattern("test", "pcre2").search("TEST")  # PCRE2 harfe duyarlı
