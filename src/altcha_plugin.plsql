-- ALTCHA proof-of-work item plug-in for Oracle APEX (dev.armands.altcha).
--
-- The browser asks the plug-in's AJAX callback for a challenge, finds the
-- number n with SHA-256(salt || n) = challenge, and stores the solution as
-- base64 JSON in the item. The validation callback checks it on submit:
-- algorithm, proof of work, HMAC signature, expiry and (optionally) single use.
-- Payload format: ALTCHA v1 (https://altcha.org/docs/).
--
-- Cryptography uses only STANDARD_HASH and UTL_RAW, so the parsing schema
-- needs no grant on DBMS_CRYPTO.

c_algorithm   constant varchar2(10) := 'SHA-256';
c_block_bytes constant pls_integer  := 64;   -- SHA-256 block size, for HMAC

---------------------------------------------------------------------------
-- Crypto helpers
---------------------------------------------------------------------------

function sha256_raw (p_data in raw) return raw is
    l_out raw(32);
begin
    select standard_hash(p_data, 'SHA256') into l_out from dual;
    return l_out;
end sha256_raw;

function sha256_hex (p_text in varchar2) return varchar2 is
begin
    return lower(rawtohex(sha256_raw(utl_i18n.string_to_raw(p_text, 'AL32UTF8'))));
end sha256_hex;

-- HMAC-SHA256 (RFC 2104): H((K xor opad) || H((K xor ipad) || m)).
function hmac_sha256_hex (p_text in varchar2, p_key in varchar2) return varchar2 is
    l_key  raw(2000) := utl_i18n.string_to_raw(p_key, 'AL32UTF8');
    l_ipad raw(64);
    l_opad raw(64);
begin
    if utl_raw.length(l_key) > c_block_bytes then
        l_key := sha256_raw(l_key);
    end if;
    l_key  := utl_raw.overlay(l_key, utl_raw.copies('00', c_block_bytes), 1, utl_raw.length(l_key));
    l_ipad := utl_raw.bit_xor(l_key, utl_raw.copies('36', c_block_bytes));
    l_opad := utl_raw.bit_xor(l_key, utl_raw.copies('5C', c_block_bytes));
    return lower(rawtohex(sha256_raw(utl_raw.concat(
        l_opad,
        sha256_raw(utl_raw.concat(l_ipad, utl_i18n.string_to_raw(p_text, 'AL32UTF8')))))));
end hmac_sha256_hex;

-- Compares two hex strings without stopping at the first difference.
function equal_hex (p_a in varchar2, p_b in varchar2) return boolean is
    l_diff pls_integer := 0;
begin
    if p_a is null or p_b is null or length(p_a) <> length(p_b) then
        return false;
    end if;
    for i in 1 .. length(p_a) loop
        l_diff := l_diff + case when substr(p_a, i, 1) = substr(p_b, i, 1) then 0 else 1 end;
    end loop;
    return l_diff = 0;
end equal_hex;

function unix_now return number is
begin
    return round((cast(sys_extract_utc(systimestamp) as date) - date '1970-01-01') * 86400);
end unix_now;

function random_hex (p_bytes in pls_integer) return varchar2 is
begin
    -- Salt only has to be unique and unguessable before it is issued; the
    -- HMAC signature, not the salt, is what binds a challenge to the server.
    return substr(lower(rawtohex(sha256_raw(utl_raw.concat(
        sys_guid(),
        utl_i18n.string_to_raw(to_char(systimestamp, 'FF9') || dbms_random.string('x', 16), 'AL32UTF8'))))),
        1, p_bytes * 2);
end random_hex;

---------------------------------------------------------------------------
-- Challenge and verification (also used by the test package)
---------------------------------------------------------------------------

function create_challenge_json (
    p_secret      in varchar2,
    p_max_number  in number,
    p_expiry_secs in number )
    return varchar2
is
    l_number    integer;
    l_salt      varchar2(100);
    l_challenge varchar2(64);
begin
    if p_secret is null or length(p_secret) < 16 then
        raise_application_error(-20800, 'ALTCHA: the HMAC secret must be at least 16 characters.');
    end if;
    l_number    := trunc(dbms_random.value(0, greatest(nvl(p_max_number, 100000), 1) + 1));
    l_salt      := random_hex(12) || '?expires=' || (unix_now + greatest(nvl(p_expiry_secs, 600), 30));
    l_challenge := sha256_hex(l_salt || to_char(l_number));
    return json_object(
        'algorithm' value c_algorithm,
        'challenge' value l_challenge,
        'maxnumber' value greatest(nvl(p_max_number, 100000), 1),
        'salt'      value l_salt,
        'signature' value hmac_sha256_hex(l_challenge, p_secret));
end create_challenge_json;

-- Returns NULL when the payload is valid, otherwise the reason code:
-- PAYLOAD, ALGORITHM, WORK, SIGNATURE, EXPIRED, REPLAYED, REPLAY_TABLE.
function verify_reason (
    p_payload_b64  in varchar2,
    p_secret       in varchar2,
    p_check_replay in boolean )
    return varchar2
is
    l_json      varchar2(4000);
    l_obj       json_object_t;
    l_salt      varchar2(400);
    l_challenge varchar2(200);
    l_signature varchar2(200);
    l_number    number;
    l_expires   number;
    e_no_table  exception;
    pragma exception_init(e_no_table, -942);
begin
    if p_payload_b64 is null or length(p_payload_b64) > 4000 then
        return 'PAYLOAD';
    end if;
    begin
        l_json := utl_i18n.raw_to_char(utl_encode.base64_decode(utl_raw.cast_to_raw(p_payload_b64)), 'AL32UTF8');
        l_obj  := json_object_t.parse(l_json);
        l_salt      := l_obj.get_string('salt');
        l_challenge := l_obj.get_string('challenge');
        l_signature := l_obj.get_string('signature');
        l_number    := l_obj.get_number('number');
    exception
        when others then
            return 'PAYLOAD';
    end;
    if l_salt is null or l_challenge is null or l_signature is null or l_number is null
       or l_number < 0 or l_number <> trunc(l_number) then
        return 'PAYLOAD';
    end if;
    if nvl(l_obj.get_string('algorithm'), '-') <> c_algorithm then
        return 'ALGORITHM';
    end if;
    if not equal_hex(sha256_hex(l_salt || to_char(l_number)), lower(l_challenge)) then
        return 'WORK';
    end if;
    if not equal_hex(hmac_sha256_hex(lower(l_challenge), p_secret), lower(l_signature)) then
        return 'SIGNATURE';
    end if;
    l_expires := to_number(regexp_substr(l_salt, '[?&]expires=([0-9]+)', 1, 1, null, 1) default null on conversion error);
    if l_expires is null or l_expires < unix_now then
        return 'EXPIRED';
    end if;
    if p_check_replay then
        begin
            execute immediate 'insert into altcha_used (signature, expires_at) values (:1, :2)'
                using lower(l_signature), l_expires;
        exception
            when dup_val_on_index then
                return 'REPLAYED';
            when e_no_table then
                return 'REPLAY_TABLE';
        end;
    end if;
    return null;
end verify_reason;

---------------------------------------------------------------------------
-- Plug-in callbacks
---------------------------------------------------------------------------

function msg (p_key in varchar2, p_default in varchar2) return varchar2 is
    l_text varchar2(4000) := apex_lang.message('DEV_ARMANDS_ALTCHA.' || p_key);
begin
    -- apex_lang.message returns the key itself when no text message exists
    return case when l_text is null or l_text = 'DEV_ARMANDS_ALTCHA.' || p_key then p_default else l_text end;
end msg;

function secret (p_plugin in apex_plugin.t_plugin) return varchar2 is
begin
    return apex_plugin_util.get_plsql_expression_result(
        p_plugin.attributes.get_varchar2(p_static_id => 'secret_expression'));
end secret;

procedure render (
    p_item   in            apex_plugin.t_item,
    p_plugin in            apex_plugin.t_plugin,
    p_param  in            apex_plugin.t_item_render_param,
    p_result in out nocopy apex_plugin.t_item_render_result )
is
    l_id varchar2(255) := p_item.name;
begin
    if p_param.is_readonly or p_param.is_printer_friendly then
        p_result.item_rendered := false;
        return;
    end if;
    apex_javascript.add_library(
        p_name      => 'altcha',
        p_directory => p_plugin.file_prefix,
        p_version   => null,
        p_key       => 'dev.armands.altcha.js');
    apex_css.add_file(
        p_name      => 'altcha',
        p_directory => p_plugin.file_prefix,
        p_version   => null,
        p_key       => 'dev.armands.altcha.css');

    -- The value is never rendered back: a solution is single use, so a page
    -- shown again after a failed validation starts a new challenge.
    sys.htp.p(
        '<div class="a-Altcha" id="' || apex_escape.html_attribute(l_id) || '_WIDGET" data-state="idle">'
     || '<input type="hidden" id="' || apex_escape.html_attribute(l_id) || '" name="'
     || apex_escape.html_attribute(l_id) || '" value="">'
     || '<button type="button" class="a-Altcha-box" role="checkbox" aria-checked="false" aria-describedby="'
     || apex_escape.html_attribute(l_id) || '_STATUS"><span class="a-Altcha-mark" aria-hidden="true"></span></button>'
     || '<span class="a-Altcha-status" id="' || apex_escape.html_attribute(l_id) || '_STATUS" aria-live="polite">'
     || apex_escape.html(msg('IDLE', 'I am not a robot')) || '</span>'
     || '<a class="a-Altcha-link" href="https://altcha.org" target="_blank" rel="noopener">ALTCHA</a>'
     || '</div>');

    apex_javascript.add_onload_code(
        'dev_armands_altcha.init(' || apex_javascript.add_value(l_id, true)
     || '{ajaxId:' || apex_javascript.add_value(apex_plugin.get_ajax_identifier, true)
     || 'auto:' || apex_javascript.add_value(nvl(p_item.attributes.get_varchar2(p_static_id => 'auto_start'), 'Y') = 'Y', true)
     || 'messages:{idle:' || apex_javascript.add_value(msg('IDLE', 'I am not a robot'), true)
     || 'working:' || apex_javascript.add_value(msg('WORKING', 'Verifying…'), true)
     || 'done:' || apex_javascript.add_value(msg('DONE', 'Verified'), true)
     || 'error:' || apex_javascript.add_value(msg('ERROR', 'Verification failed. Click to try again.'), false)
     || '}});');

    p_result.is_navigable     := true;
    p_result.navigable_dom_id := l_id || '_WIDGET';
end render;

procedure ajax (
    p_item   in            apex_plugin.t_item,
    p_plugin in            apex_plugin.t_plugin,
    p_param  in            apex_plugin.t_item_ajax_param,
    p_result in out nocopy apex_plugin.t_item_ajax_result )
is
begin
    owa_util.mime_header('application/json', false);
    owa_util.http_header_close;
    sys.htp.p(create_challenge_json(
        p_secret      => secret(p_plugin),
        p_max_number  => to_number(p_item.attributes.get_varchar2(p_static_id => 'max_number')),
        p_expiry_secs => to_number(p_item.attributes.get_varchar2(p_static_id => 'expiry_seconds'))));
end ajax;

procedure validation (
    p_item   in            apex_plugin.t_item,
    p_plugin in            apex_plugin.t_plugin,
    p_param  in            apex_plugin.t_item_validation_param,
    p_result in out nocopy apex_plugin.t_item_validation_result )
is
    l_reason varchar2(30);
begin
    if p_param.value is null then
        p_result.message := msg('REQUIRED', 'Please complete the verification.');
        return;
    end if;
    l_reason := verify_reason(
        p_payload_b64  => p_param.value,
        p_secret       => secret(p_plugin),
        p_check_replay => nvl(p_item.attributes.get_varchar2(p_static_id => 'replay_protection'), 'Y') = 'Y');
    if l_reason = 'REPLAY_TABLE' then
        p_result.message := 'ALTCHA: table ALTCHA_USED is missing. Run install/altcha_used.sql or switch off replay protection.';
    elsif l_reason = 'EXPIRED' then
        p_result.message := msg('EXPIRED', 'The verification expired. Please verify again.');
    elsif l_reason is not null then
        apex_debug.warn('ALTCHA validation failed: %s', l_reason);
        p_result.message := msg('INVALID', 'The verification failed. Please verify again.');
    end if;
end validation;
