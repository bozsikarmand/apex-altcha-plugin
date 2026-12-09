-- Tests for the plug-in's core (package ALTCHA_CORE, built by scripts/build.py).
-- Run in a scratch schema:  @tests/run_tests.sql
-- Creates ALTCHA_CORE and ALTCHA_USED, drops both at the end.
set serveroutput on size unlimited
set feedback off define off
whenever sqlerror exit failure rollback

begin
    execute immediate 'drop table altcha_used purge';
exception when others then null;
end;
/

@@altcha_core.sql

declare
    c_secret constant varchar2(40) := 'test-secret-0123456789';
    g_fail   pls_integer := 0;
    g_total  pls_integer := 0;
    l_json   json_object_t;
    l_salt   varchar2(200);
    l_chal   varchar2(64);
    l_sig    varchar2(64);
    l_max    number;
    l_found  number;
    l_good   varchar2(4000);
    l_err    varchar2(4000);

    procedure check_eq (p_name in varchar2, p_got in varchar2, p_expected in varchar2) is
    begin
        g_total := g_total + 1;
        if (p_got = p_expected) or (p_got is null and p_expected is null) then
            dbms_output.put_line('PASS  ' || p_name);
        else
            g_fail := g_fail + 1;
            dbms_output.put_line('FAIL  ' || p_name || ': got [' || p_got || '] expected [' || p_expected || ']');
        end if;
    end check_eq;

    function b64 (p_text in varchar2) return varchar2 is
    begin
        return replace(replace(utl_raw.cast_to_varchar2(utl_encode.base64_encode(
            utl_i18n.string_to_raw(p_text, 'AL32UTF8'))), chr(13)), chr(10));
    end b64;

    function payload (p_alg in varchar2, p_challenge in varchar2, p_number in number,
                      p_salt in varchar2, p_signature in varchar2) return varchar2 is
    begin
        return b64(json_object('algorithm' value p_alg, 'challenge' value p_challenge,
                               'number' value p_number, 'salt' value p_salt,
                               'signature' value p_signature, 'took' value 12));
    end payload;

    -- A challenge as the server would issue it, with a chosen salt and number.
    function signed (p_salt in varchar2, p_number in number, p_secret in varchar2 default c_secret)
        return varchar2 is
        l_challenge varchar2(64) := altcha_core.sha256_hex(p_salt || p_number);
    begin
        return payload('SHA-256', l_challenge, p_number, p_salt,
                       altcha_core.hmac_sha256_hex(l_challenge, p_secret));
    end signed;

    function future return varchar2 is
    begin
        return to_char(round((cast(sys_extract_utc(systimestamp) as date) - date '1970-01-01') * 86400) + 300);
    end future;

begin
    -- Known-answer vectors
    check_eq('sha256 "abc" (FIPS 180-2)', altcha_core.sha256_hex('abc'),
             'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    check_eq('sha256 UTF-8 text', altcha_core.sha256_hex(unistr('\00E1rv\00EDzt\0171r\0151')),
             '57413fe6f1844b6dba9dc3e4d6c8a3218abd2f860affdb331ad082cb65917a86');
    check_eq('hmac RFC 4231 case 2', altcha_core.hmac_sha256_hex('what do ya want for nothing?', 'Jefe'),
             '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
    check_eq('hmac key longer than the block',
             altcha_core.hmac_sha256_hex('challenge-text',
                 'a-secret-key-that-is-longer-than-sixty-four-bytes-for-the-hmac-block-size!!'),
             '6b4239db86b4aff72f592ddf37a8b787d5f7ded4037904ab535ed19b9871515d');

    -- Challenge issue
    begin
        l_err := altcha_core.create_challenge_json('short', 1000, 60);
        check_eq('short secret is refused', 'no error', 'ORA-20800');
    exception when others then
        check_eq('short secret is refused', to_char(sqlcode), '-20800');
    end;

    l_json := json_object_t.parse(altcha_core.create_challenge_json(c_secret, 5000, 120));
    l_salt := l_json.get_string('salt');
    l_chal := l_json.get_string('challenge');
    l_sig  := l_json.get_string('signature');
    l_max  := l_json.get_number('maxnumber');
    check_eq('challenge carries algorithm', l_json.get_string('algorithm'), 'SHA-256');
    check_eq('challenge carries maxnumber', to_char(l_max), '5000');
    check_eq('salt carries expiry', case when regexp_like(l_salt, '^[0-9a-f]{24}\?expires=[0-9]{10}$') then 'Y' end, 'Y');
    check_eq('signature is the HMAC of the challenge', l_sig, altcha_core.hmac_sha256_hex(l_chal, c_secret));

    -- Solve it the way the browser does
    for n in 0 .. l_max loop
        if altcha_core.sha256_hex(l_salt || n) = l_chal then
            l_found := n;
            exit;
        end if;
    end loop;
    check_eq('brute force finds the number', case when l_found is not null then 'Y' end, 'Y');
    l_good := payload('SHA-256', l_chal, l_found, l_salt, l_sig);

    -- Verification
    check_eq('valid solution', altcha_core.verify_reason(l_good, c_secret, false), null);
    check_eq('upper-case hex accepted', altcha_core.verify_reason(
             payload('SHA-256', upper(l_chal), l_found, l_salt, upper(l_sig)), c_secret, false), null);
    check_eq('empty payload', altcha_core.verify_reason(null, c_secret, false), 'PAYLOAD');
    check_eq('not base64 JSON', altcha_core.verify_reason('bm90IGpzb24=', c_secret, false), 'PAYLOAD');
    check_eq('missing field', altcha_core.verify_reason(b64('{"algorithm":"SHA-256"}'), c_secret, false), 'PAYLOAD');
    check_eq('negative number', altcha_core.verify_reason(
             payload('SHA-256', l_chal, -1, l_salt, l_sig), c_secret, false), 'PAYLOAD');
    check_eq('fractional number', altcha_core.verify_reason(
             payload('SHA-256', l_chal, l_found + 0.5, l_salt, l_sig), c_secret, false), 'PAYLOAD');
    check_eq('other algorithm', altcha_core.verify_reason(
             payload('SHA-1', l_chal, l_found, l_salt, l_sig), c_secret, false), 'ALGORITHM');
    check_eq('wrong number', altcha_core.verify_reason(
             payload('SHA-256', l_chal, l_found + 1, l_salt, l_sig), c_secret, false), 'WORK');
    check_eq('salt changed (expiry extended)', altcha_core.verify_reason(
             payload('SHA-256', l_chal, l_found, l_salt || '9', l_sig), c_secret, false), 'WORK');
    check_eq('wrong secret', altcha_core.verify_reason(l_good, c_secret || 'x', false), 'SIGNATURE');
    check_eq('self-made challenge, own signature', altcha_core.verify_reason(
             signed('ffff?expires=' || future, 7, 'attacker-secret-0123'), c_secret, false), 'SIGNATURE');
    check_eq('expired', altcha_core.verify_reason(signed('abcd?expires=1000', 3), c_secret, false), 'EXPIRED');
    check_eq('no expiry in salt', altcha_core.verify_reason(signed('abcd', 3), c_secret, false), 'EXPIRED');
    check_eq('expiry param in the middle', altcha_core.verify_reason(
             signed('abcd?x=1&expires=' || future, 3), c_secret, false), null);

    -- Replay protection
    check_eq('replay table missing', altcha_core.verify_reason(l_good, c_secret, true), 'REPLAY_TABLE');
    execute immediate 'create table altcha_used (signature varchar2(64) primary key, '
                   || 'expires_at number not null, used_at date default sysdate not null)';
    check_eq('first use accepted', altcha_core.verify_reason(l_good, c_secret, true), null);
    check_eq('second use refused', altcha_core.verify_reason(l_good, c_secret, true), 'REPLAYED');
    check_eq('replay check is case-insensitive', altcha_core.verify_reason(
             payload('SHA-256', l_chal, l_found, l_salt, upper(l_sig)), c_secret, true), 'REPLAYED');
    rollback;

    dbms_output.put_line(chr(10) || (g_total - g_fail) || '/' || g_total || ' passed');
    if g_fail > 0 then
        raise_application_error(-20000, g_fail || ' test(s) failed');
    end if;
end;
/

drop table altcha_used purge;
drop package altcha_core;
exit
