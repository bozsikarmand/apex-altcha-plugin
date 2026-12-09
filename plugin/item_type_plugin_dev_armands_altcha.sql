prompt --application/set_environment
set define off verify off feedback off
whenever sqlerror exit sql.sqlcode rollback
--------------------------------------------------------------------------------
-- ALTCHA proof-of-work item plug-in 1.0.0 (DEV.ARMANDS.ALTCHA)
-- https://github.com/bozsikarmand/apex-altcha-plugin
-- Import: Shared Components > Plug-ins > Import, or run this file in SQLcl after
-- apex_application_install.set_workspace / set_application_id.
-- Requires Oracle APEX 24.2 or later.
--------------------------------------------------------------------------------
begin
wwv_flow_imp.import_begin (
 p_version_yyyy_mm_dd=>'2024.11.30'
,p_release=>'24.2.0'
,p_default_workspace_id=>0
,p_default_application_id=>100
,p_default_id_offset=>0
,p_default_owner=>'APEX_PUBLIC_USER'
);
end;
/
prompt --application/shared_components/plugins/item_type/dev_armands_altcha
begin
wwv_flow_imp_shared.create_plugin(
 p_id=>wwv_flow_imp.id(72118400000000)
,p_plugin_type=>'ITEM TYPE'
,p_name=>'DEV.ARMANDS.ALTCHA'
,p_display_name=>'ALTCHA Proof-of-Work'
,p_supported_component_types=>'APEX_APPLICATION_PAGE_ITEMS'
,p_plsql_code=>wwv_flow_string.join(wwv_flow_t_varchar2(
'-- ALTCHA proof-of-work item plug-in for Oracle APEX (dev.armands.altcha).'
,'--'
,'-- The browser asks the plug-in''s AJAX callback for a challenge, finds the'
,'-- number n with SHA-256(salt || n) = challenge, and stores the solution as'
,'-- base64 JSON in the item. The validation callback checks it on submit:'
,'-- algorithm, proof of work, HMAC signature, expiry and (optionally) single use.'
,'-- Payload format: ALTCHA v1 (https://altcha.org/docs/).'
,'--'
,'-- Cryptography uses only STANDARD_HASH and UTL_RAW, so the parsing schema'
,'-- needs no grant on DBMS_CRYPTO.'
,''
,'c_algorithm   constant varchar2(10) := ''SHA-256'';'
,'c_block_bytes constant pls_integer  := 64;   -- SHA-256 block size, for HMAC'
,''
,'---------------------------------------------------------------------------'
,'-- Crypto helpers'
,'---------------------------------------------------------------------------'
,''
,'function sha256_raw (p_data in raw) return raw is'
,'    l_out raw(32);'
,'begin'
,'    select standard_hash(p_data, ''SHA256'') into l_out from dual;'
,'    return l_out;'
,'end sha256_raw;'
,''
,'function sha256_hex (p_text in varchar2) return varchar2 is'
,'begin'
,'    return lower(rawtohex(sha256_raw(utl_i18n.string_to_raw(p_text, ''AL32UTF8''))));'
,'end sha256_hex;'
,''
,'-- HMAC-SHA256 (RFC 2104): H((K xor opad) || H((K xor ipad) || m)).'
,'function hmac_sha256_hex (p_text in varchar2, p_key in varchar2) return varchar2 is'
,'    l_key  raw(2000) := utl_i18n.string_to_raw(p_key, ''AL32UTF8'');'
,'    l_ipad raw(64);'
,'    l_opad raw(64);'
,'begin'
,'    if utl_raw.length(l_key) > c_block_bytes then'
,'        l_key := sha256_raw(l_key);'
,'    end if;'
,'    l_key  := utl_raw.overlay(l_key, utl_raw.copies(''00'', c_block_bytes), 1, utl_raw.length(l_key));'
,'    l_ipad := utl_raw.bit_xor(l_key, utl_raw.copies(''36'', c_block_bytes));'
,'    l_opad := utl_raw.bit_xor(l_key, utl_raw.copies(''5C'', c_block_bytes));'
,'    return lower(rawtohex(sha256_raw(utl_raw.concat('
,'        l_opad,'
,'        sha256_raw(utl_raw.concat(l_ipad, utl_i18n.string_to_raw(p_text, ''AL32UTF8'')))))));'
,'end hmac_sha256_hex;'
,''
,'-- Compares two hex strings without stopping at the first difference.'
,'function equal_hex (p_a in varchar2, p_b in varchar2) return boolean is'
,'    l_diff pls_integer := 0;'
,'begin'
,'    if p_a is null or p_b is null or length(p_a) <> length(p_b) then'
,'        return false;'
,'    end if;'
,'    for i in 1 .. length(p_a) loop'
,'        l_diff := l_diff + case when substr(p_a, i, 1) = substr(p_b, i, 1) then 0 else 1 end;'
,'    end loop;'
,'    return l_diff = 0;'
,'end equal_hex;'
,''
,'function unix_now return number is'
,'begin'
,'    return round((cast(sys_extract_utc(systimestamp) as date) - date ''1970-01-01'') * 86400);'
,'end unix_now;'
,''
,'function random_hex (p_bytes in pls_integer) return varchar2 is'
,'begin'
,'    -- Salt only has to be unique and unguessable before it is issued; the'
,'    -- HMAC signature, not the salt, is what binds a challenge to the server.'
,'    return substr(lower(rawtohex(sha256_raw(utl_raw.concat('
,'        sys_guid(),'
,'        utl_i18n.string_to_raw(to_char(systimestamp, ''FF9'') || dbms_random.string(''x'', 16), ''AL32UTF8''))))),'
,'        1, p_bytes * 2);'
,'end random_hex;'
,''
,'---------------------------------------------------------------------------'
,'-- Challenge and verification (also used by the test package)'
,'---------------------------------------------------------------------------'
,''
,'function create_challenge_json ('
,'    p_secret      in varchar2,'
,'    p_max_number  in number,'
,'    p_expiry_secs in number )'
,'    return varchar2'
,'is'
,'    l_number    integer;'
,'    l_salt      varchar2(100);'
,'    l_challenge varchar2(64);'
,'begin'
,'    if p_secret is null or length(p_secret) < 16 then'
,'        raise_application_error(-20800, ''ALTCHA: the HMAC secret must be at least 16 characters.'');'
,'    end if;'
,'    l_number    := trunc(dbms_random.value(0, greatest(nvl(p_max_number, 100000), 1) + 1));'
,'    l_salt      := random_hex(12) || ''?expires='' || (unix_now + greatest(nvl(p_expiry_secs, 600), 30));'
,'    l_challenge := sha256_hex(l_salt || to_char(l_number));'
,'    return json_object('
,'        ''algorithm'' value c_algorithm,'
,'        ''challenge'' value l_challenge,'
,'        ''maxnumber'' value greatest(nvl(p_max_number, 100000), 1),'
,'        ''salt''      value l_salt,'
,'        ''signature'' value hmac_sha256_hex(l_challenge, p_secret));'
,'end create_challenge_json;'
,''
,'-- Returns NULL when the payload is valid, otherwise the reason code:'
,'-- PAYLOAD, ALGORITHM, WORK, SIGNATURE, EXPIRED, REPLAYED, REPLAY_TABLE.'
,'function verify_reason ('
,'    p_payload_b64  in varchar2,'
,'    p_secret       in varchar2,'
,'    p_check_replay in boolean )'
,'    return varchar2'
,'is'
,'    l_json      varchar2(4000);'
,'    l_obj       json_object_t;'
,'    l_salt      varchar2(400);'
,'    l_challenge varchar2(200);'
,'    l_signature varchar2(200);'
,'    l_number    number;'
,'    l_expires   number;'
,'    e_no_table  exception;'
,'    pragma exception_init(e_no_table, -942);'
,'begin'
,'    if p_payload_b64 is null or length(p_payload_b64) > 4000 then'
,'        return ''PAYLOAD'';'
,'    end if;'
,'    begin'
,'        l_json := utl_i18n.raw_to_char(utl_encode.base64_decode(utl_raw.cast_to_raw(p_payload_b64)), ''AL32UTF8'');'
,'        l_obj  := json_object_t.parse(l_json);'
,'        l_salt      := l_obj.get_string(''salt'');'
,'        l_challenge := l_obj.get_string(''challenge'');'
,'        l_signature := l_obj.get_string(''signature'');'
,'        l_number    := l_obj.get_number(''number'');'
,'    exception'
,'        when others then'
,'            return ''PAYLOAD'';'
,'    end;'
,'    if l_salt is null or l_challenge is null or l_signature is null or l_number is null'
,'       or l_number < 0 or l_number <> trunc(l_number) then'
,'        return ''PAYLOAD'';'
,'    end if;'
,'    if nvl(l_obj.get_string(''algorithm''), ''-'') <> c_algorithm then'
,'        return ''ALGORITHM'';'
,'    end if;'
,'    if not equal_hex(sha256_hex(l_salt || to_char(l_number)), lower(l_challenge)) then'
,'        return ''WORK'';'
,'    end if;'
,'    if not equal_hex(hmac_sha256_hex(lower(l_challenge), p_secret), lower(l_signature)) then'
,'        return ''SIGNATURE'';'
,'    end if;'
,'    l_expires := to_number(regexp_substr(l_salt, ''[?&]expires=([0-9]+)'', 1, 1, null, 1) default null on conversion error);'
,'    if l_expires is null or l_expires < unix_now then'
,'        return ''EXPIRED'';'
,'    end if;'
,'    if p_check_replay then'
,'        begin'
,'            execute immediate ''insert into altcha_used (signature, expires_at) values (:1, :2)'''
,'                using lower(l_signature), l_expires;'
,'        exception'
,'            when dup_val_on_index then'
,'                return ''REPLAYED'';'
,'            when e_no_table then'
,'                return ''REPLAY_TABLE'';'
,'        end;'
,'    end if;'
,'    return null;'
,'end verify_reason;'
,''
,'---------------------------------------------------------------------------'
,'-- Plug-in callbacks'
,'---------------------------------------------------------------------------'
,''
,'function msg (p_key in varchar2, p_default in varchar2) return varchar2 is'
,'    l_text varchar2(4000) := apex_lang.message(''DEV_ARMANDS_ALTCHA.'' || p_key);'
,'begin'
,'    -- apex_lang.message returns the key itself when no text message exists'
,'    return case when l_text is null or l_text = ''DEV_ARMANDS_ALTCHA.'' || p_key then p_default else l_text end;'
,'end msg;'
,''
,'function secret (p_plugin in apex_plugin.t_plugin) return varchar2 is'
,'begin'
,'    return apex_plugin_util.get_plsql_expression_result('
,'        p_plugin.attributes.get_varchar2(p_static_id => ''secret_expression''));'
,'end secret;'
,''
,'procedure render ('
,'    p_item   in            apex_plugin.t_item,'
,'    p_plugin in            apex_plugin.t_plugin,'
,'    p_param  in            apex_plugin.t_item_render_param,'
,'    p_result in out nocopy apex_plugin.t_item_render_result )'
,'is'
,'    l_id varchar2(255) := p_item.name;'
,'begin'
,'    if p_param.is_readonly or p_param.is_printer_friendly then'
,'        p_result.item_rendered := false;'
,'        return;'
,'    end if;'
,'    apex_javascript.add_library('
,'        p_name      => ''altcha'','
,'        p_directory => p_plugin.file_prefix,'
,'        p_version   => null,'
,'        p_key       => ''dev.armands.altcha.js'');'
,'    apex_css.add_file('
,'        p_name      => ''altcha'','
,'        p_directory => p_plugin.file_prefix,'
,'        p_version   => null,'
,'        p_key       => ''dev.armands.altcha.css'');'
,''
,'    -- The value is never rendered back: a solution is single use, so a page'
,'    -- shown again after a failed validation starts a new challenge.'
,'    sys.htp.p('
,'        ''<div class="a-Altcha" id="'' || apex_escape.html_attribute(l_id) || ''_WIDGET" data-state="idle">'''
,'     || ''<input type="hidden" id="'' || apex_escape.html_attribute(l_id) || ''" name="'''
,'     || apex_escape.html_attribute(l_id) || ''" value="">'''
,'     || ''<button type="button" class="a-Altcha-box" role="checkbox" aria-checked="false" aria-describedby="'''
,'     || apex_escape.html_attribute(l_id) || ''_STATUS"><span class="a-Altcha-mark" aria-hidden="true"></span></button>'''
,'     || ''<span class="a-Altcha-status" id="'' || apex_escape.html_attribute(l_id) || ''_STATUS" aria-live="polite">'''
,'     || apex_escape.html(msg(''IDLE'', ''I am not a robot'')) || ''</span>'''
,'     || ''<a class="a-Altcha-link" href="https://altcha.org" target="_blank" rel="noopener">ALTCHA</a>'''
,'     || ''</div>'');'
,''
,'    apex_javascript.add_onload_code('
,'        ''dev_armands_altcha.init('' || apex_javascript.add_value(l_id, true)'
,'     || ''{ajaxId:'' || apex_javascript.add_value(apex_plugin.get_ajax_identifier, true)'
,'     || ''auto:'' || apex_javascript.add_value(nvl(p_item.attributes.get_varchar2(p_static_id => ''auto_start''), ''Y'') = ''Y'', true)'
,'     || ''messages:{idle:'' || apex_javascript.add_value(msg(''IDLE'', ''I am not a robot''), true)'
,'     || ''working:'' || apex_javascript.add_value(msg(''WORKING'', ''Verifying…''), true)'
,'     || ''done:'' || apex_javascript.add_value(msg(''DONE'', ''Verified''), true)'
,'     || ''error:'' || apex_javascript.add_value(msg(''ERROR'', ''Verification failed. Click to try again.''), false)'
,'     || ''}});'');'
,''
,'    p_result.is_navigable     := true;'
,'    p_result.navigable_dom_id := l_id || ''_WIDGET'';'
,'end render;'
,''
,'procedure ajax ('
,'    p_item   in            apex_plugin.t_item,'
,'    p_plugin in            apex_plugin.t_plugin,'
,'    p_param  in            apex_plugin.t_item_ajax_param,'
,'    p_result in out nocopy apex_plugin.t_item_ajax_result )'
,'is'
,'begin'
,'    owa_util.mime_header(''application/json'', false);'
,'    owa_util.http_header_close;'
,'    sys.htp.p(create_challenge_json('
,'        p_secret      => secret(p_plugin),'
,'        p_max_number  => to_number(p_item.attributes.get_varchar2(p_static_id => ''max_number'')),'
,'        p_expiry_secs => to_number(p_item.attributes.get_varchar2(p_static_id => ''expiry_seconds''))));'
,'end ajax;'
,''
,'procedure validation ('
,'    p_item   in            apex_plugin.t_item,'
,'    p_plugin in            apex_plugin.t_plugin,'
,'    p_param  in            apex_plugin.t_item_validation_param,'
,'    p_result in out nocopy apex_plugin.t_item_validation_result )'
,'is'
,'    l_reason varchar2(30);'
,'begin'
,'    if p_param.value is null then'
,'        p_result.message := msg(''REQUIRED'', ''Please complete the verification.'');'
,'        return;'
,'    end if;'
,'    l_reason := verify_reason('
,'        p_payload_b64  => p_param.value,'
,'        p_secret       => secret(p_plugin),'
,'        p_check_replay => nvl(p_item.attributes.get_varchar2(p_static_id => ''replay_protection''), ''Y'') = ''Y'');'
,'    if l_reason = ''REPLAY_TABLE'' then'
,'        p_result.message := ''ALTCHA: table ALTCHA_USED is missing. Run install/altcha_used.sql or switch off replay protection.'';'
,'    elsif l_reason = ''EXPIRED'' then'
,'        p_result.message := msg(''EXPIRED'', ''The verification expired. Please verify again.'');'
,'    elsif l_reason is not null then'
,'        apex_debug.warn(''ALTCHA validation failed: %s'', l_reason);'
,'        p_result.message := msg(''INVALID'', ''The verification failed. Please verify again.'');'
,'    end if;'
,'end validation;'))
,p_api_version=>3
,p_render_function=>'render'
,p_ajax_function=>'ajax'
,p_validation_function=>'validation'
,p_standard_attributes=>'VISIBLE:FORM_ELEMENT:SESSION_STATE'
,p_substitute_attributes=>true
,p_subscribe_plugin_settings=>true
,p_help_text=>'Privacy-friendly proof-of-work CAPTCHA (ALTCHA). The browser solves a SHA-256 puzzle issued and signed by the database; the item''s validation checks the proof of work, the HMAC signature, the expiry and single use. No third-party service, no cookies, no tracking.'
,p_version_identifier=>'1.0.0'
,p_about_url=>'https://github.com/bozsikarmand/apex-altcha-plugin'
,p_files_version=>42284028
);
end;
/
begin
wwv_flow_imp_shared.create_plugin_attribute(
 p_id=>wwv_flow_imp.id(72118400000010)
,p_plugin_id=>wwv_flow_imp.id(72118400000000)
,p_attribute_scope=>'APPLICATION'
,p_attribute_sequence=>1
,p_display_sequence=>10
,p_static_id=>'secret_expression'
,p_prompt=>'HMAC Secret (PL/SQL Expression)'
,p_attribute_type=>'PLSQL EXPRESSION'
,p_is_required=>true
,p_examples=>'my_secrets_pkg.get(''ALTCHA'')'
,p_is_translatable=>false
,p_help_text=>'PL/SQL expression that returns the HMAC secret used to sign challenges, at least 16 characters. Keep it out of the application export, for example in a table or a database vault. Changing it invalidates every challenge in flight.'
);
end;
/
begin
wwv_flow_imp_shared.create_plugin_attribute(
 p_id=>wwv_flow_imp.id(72118400000011)
,p_plugin_id=>wwv_flow_imp.id(72118400000000)
,p_attribute_scope=>'COMPONENT'
,p_attribute_sequence=>1
,p_display_sequence=>10
,p_static_id=>'max_number'
,p_prompt=>'Difficulty (Maximum Number)'
,p_attribute_type=>'INTEGER'
,p_is_required=>true
,p_default_value=>'100000'
,p_min_value=>1000
,p_max_value=>10000000
,p_is_translatable=>false
,p_help_text=>'Upper bound of the number the browser searches for. The expected work is half of it: the default takes a few hundred milliseconds on a laptop; test on the slowest devices you support.'
);
end;
/
begin
wwv_flow_imp_shared.create_plugin_attribute(
 p_id=>wwv_flow_imp.id(72118400000012)
,p_plugin_id=>wwv_flow_imp.id(72118400000000)
,p_attribute_scope=>'COMPONENT'
,p_attribute_sequence=>2
,p_display_sequence=>20
,p_static_id=>'expiry_seconds'
,p_prompt=>'Challenge Expiry'
,p_attribute_type=>'INTEGER'
,p_is_required=>true
,p_default_value=>'600'
,p_min_value=>30
,p_max_value=>86400
,p_unit=>'seconds'
,p_is_translatable=>false
,p_help_text=>'How long a challenge stays valid after it was issued.'
);
end;
/
begin
wwv_flow_imp_shared.create_plugin_attribute(
 p_id=>wwv_flow_imp.id(72118400000013)
,p_plugin_id=>wwv_flow_imp.id(72118400000000)
,p_attribute_scope=>'COMPONENT'
,p_attribute_sequence=>3
,p_display_sequence=>30
,p_static_id=>'auto_start'
,p_prompt=>'Solve on Page Load'
,p_attribute_type=>'CHECKBOX'
,p_is_required=>false
,p_default_value=>'Y'
,p_is_translatable=>false
,p_help_text=>'When on, the challenge is solved as soon as the page loads, so the user usually finds it already verified. When off, the user starts it by clicking the box.'
);
end;
/
begin
wwv_flow_imp_shared.create_plugin_attribute(
 p_id=>wwv_flow_imp.id(72118400000014)
,p_plugin_id=>wwv_flow_imp.id(72118400000000)
,p_attribute_scope=>'COMPONENT'
,p_attribute_sequence=>4
,p_display_sequence=>40
,p_static_id=>'replay_protection'
,p_prompt=>'Replay Protection'
,p_attribute_type=>'CHECKBOX'
,p_is_required=>false
,p_default_value=>'Y'
,p_is_translatable=>false
,p_help_text=>'When on, each solution is accepted once: its signature is stored in table ALTCHA_USED (install/altcha_used.sql) until the challenge expires.'
);
end;
/
begin
wwv_flow_imp.g_varchar2_table := wwv_flow_imp.empty_varchar2_table;
wwv_flow_imp.g_varchar2_table(1) := '2F2A0A202A20414C544348412070726F6F662D6F662D776F726B206974656D20706C75672D696E20666F72204F7261636C6520415045583A20636C69656E7420736964652E0A202A20466574636865732061206368616C6C656E67652066726F6D2074686520706C75672D696E277320414A41582063616C6C6261636B2C2066696E647320746865206E756D626572206E20776974680A202A205348412D3235362873616C74202B206E29203D3D206368616C6C656E67652C20616E642073746F72657320746865';
wwv_flow_imp.g_varchar2_table(2) := '20626173653634204A534F4E20736F6C7574696F6E20696E20746865206974656D2E0A202A20546865207365617263682072756E7320696E20612057656220576F726B65723B20696620746865207061676527732043535020666F726269647320626C6F623A20776F726B6572732069740A202A2072756E73206F6E20746865206D61696E2074687265616420696E20736D616C6C20736C696365732E0A202A2F0A2F2A20676C6F62616C2061706578202A2F0A77696E646F772E6465765F61726D616E64735F61';
wwv_flow_imp.g_varchar2_table(3) := '6C74636861203D202866756E6374696F6E202829207B0A202020202275736520737472696374223B0A0A202020202F2F205368617265642062792074686520776F726B657220616E6420746865206D61696E2D7468726561642066616C6C6261636B2E0A202020206173796E632066756E6374696F6E20736F6C7665286368616C6C656E67652C2073616C742C206D61782C2073746172742C20697343616E63656C6C656429207B0A2020202020202020636F6E737420656E63203D206E65772054657874456E63';
wwv_flow_imp.g_varchar2_table(4) := '6F64657228293B0A2020202020202020636F6E737420746172676574203D206368616C6C656E67652E746F4C6F7765724361736528293B0A2020202020202020666F7220286C6574206E203D207374617274207C7C20303B206E203C3D206D61783B206E2B2B29207B0A202020202020202020202020636F6E737420627566203D2061776169742063727970746F2E737562746C652E64696765737428225348412D323536222C20656E632E656E636F64652873616C74202B206E29293B0A202020202020202020';
wwv_flow_imp.g_varchar2_table(5) := '2020206C657420686578203D2022223B0A202020202020202020202020636F6E7374206279746573203D206E65772055696E7438417272617928627566293B0A202020202020202020202020666F7220286C65742069203D20303B2069203C2062797465732E6C656E6774683B20692B2B29207B0A20202020202020202020202020202020686578202B3D2062797465735B695D2E746F537472696E67283136292E706164537461727428322C20223022293B0A2020202020202020202020207D0A202020202020';
wwv_flow_imp.g_varchar2_table(6) := '20202020202069662028686578203D3D3D2074617267657429207B0A2020202020202020202020202020202072657475726E206E3B0A2020202020202020202020207D0A20202020202020202020202069662028697343616E63656C6C6564202626206E202520353030203D3D3D203029207B0A2020202020202020202020202020202069662028697343616E63656C6C6564282929207B0A202020202020202020202020202020202020202072657475726E206E756C6C3B0A2020202020202020202020202020';
wwv_flow_imp.g_varchar2_table(7) := '20207D0A202020202020202020202020202020206177616974206E65772050726F6D69736528287229203D3E2073657454696D656F757428722C203029293B202F2F206C65742074686520554920627265617468650A2020202020202020202020207D0A20202020202020207D0A202020202020202072657475726E206E756C6C3B0A202020207D0A0A2020202066756E6374696F6E20696E576F726B6572286329207B0A2020202020202020636F6E737420737263203D0A20202020202020202020202022636F';
wwv_flow_imp.g_varchar2_table(8) := '6E737420736F6C7665203D2022202B20736F6C76652E746F537472696E672829202B20223B22202B0A202020202020202020202020226F6E6D657373616765203D206173796E6320286529203D3E207B20636F6E73742063203D20652E646174613B22202B0A2020202020202020202020202220706F73744D65737361676528617761697420736F6C766528632E6368616C6C656E67652C20632E73616C742C20632E6D61786E756D6265722C203029293B207D3B223B0A202020202020202072657475726E206E';
wwv_flow_imp.g_varchar2_table(9) := '65772050726F6D69736528287265736F6C76652C2072656A65637429203D3E207B0A2020202020202020202020206C657420776F726B65723B0A202020202020202020202020747279207B0A20202020202020202020202020202020776F726B6572203D206E657720576F726B65722855524C2E6372656174654F626A65637455524C286E657720426C6F62285B7372635D2C207B20747970653A2022746578742F6A61766173637269707422207D2929293B0A2020202020202020202020207D20636174636820';
wwv_flow_imp.g_varchar2_table(10) := '286529207B0A2020202020202020202020202020202072656A6563742865293B0A2020202020202020202020202020202072657475726E3B0A2020202020202020202020207D0A202020202020202020202020776F726B65722E6F6E6D657373616765203D20286529203D3E207B0A20202020202020202020202020202020776F726B65722E7465726D696E61746528293B0A202020202020202020202020202020207265736F6C766528652E64617461293B0A2020202020202020202020207D3B0A2020202020';
wwv_flow_imp.g_varchar2_table(11) := '20202020202020776F726B65722E6F6E6572726F72203D20286529203D3E207B0A20202020202020202020202020202020776F726B65722E7465726D696E61746528293B0A2020202020202020202020202020202072656A6563742865293B0A2020202020202020202020207D3B0A202020202020202020202020776F726B65722E706F73744D6573736167652863293B0A20202020202020207D293B0A202020207D0A0A2020202066756E6374696F6E207061796C6F616428632C206E756D6265722C20746F6F';
wwv_flow_imp.g_varchar2_table(12) := '6B29207B0A202020202020202072657475726E2062746F61284A534F4E2E737472696E67696679287B0A202020202020202020202020616C676F726974686D3A20632E616C676F726974686D2C0A2020202020202020202020206368616C6C656E67653A20632E6368616C6C656E67652C0A2020202020202020202020206E756D6265723A206E756D6265722C0A20202020202020202020202073616C743A20632E73616C742C0A2020202020202020202020207369676E61747572653A20632E7369676E617475';
wwv_flow_imp.g_varchar2_table(13) := '72652C0A202020202020202020202020746F6F6B3A20746F6F6B0A20202020202020207D29293B0A202020207D0A0A2020202066756E6374696F6E20696E6974286974656D49642C206F707429207B0A2020202020202020636F6E737420776964676574203D20646F63756D656E742E676574456C656D656E7442794964286974656D4964202B20225F57494447455422293B0A2020202020202020636F6E737420696E707574203D20646F63756D656E742E676574456C656D656E7442794964286974656D4964';
wwv_flow_imp.g_varchar2_table(14) := '293B0A2020202020202020636F6E737420626F78203D207769646765742E717565727953656C6563746F7228222E612D416C746368612D626F7822293B0A2020202020202020636F6E737420737461747573203D207769646765742E717565727953656C6563746F7228222E612D416C746368612D73746174757322293B0A20202020202020206C65742072756E6E696E67203D2066616C73653B0A0A202020202020202066756E6374696F6E207365742873746174652C207465787429207B0A20202020202020';
wwv_flow_imp.g_varchar2_table(15) := '20202020207769646765742E646174617365742E7374617465203D2073746174653B0A202020202020202020202020626F782E7365744174747269627574652822617269612D636865636B6564222C207374617465203D3D3D2022646F6E6522203F20227472756522203A202266616C736522293B0A202020202020202020202020626F782E64697361626C6564203D207374617465203D3D3D2022776F726B696E6722207C7C207374617465203D3D3D2022646F6E65223B0A2020202020202020202020207374';
wwv_flow_imp.g_varchar2_table(16) := '617475732E74657874436F6E74656E74203D20746578743B0A20202020202020207D0A0A20202020202020206173796E632066756E6374696F6E2072756E2829207B0A2020202020202020202020206966202872756E6E696E67207C7C207769646765742E646174617365742E7374617465203D3D3D2022646F6E652229207B0A2020202020202020202020202020202072657475726E3B0A2020202020202020202020207D0A20202020202020202020202072756E6E696E67203D20747275653B0A2020202020';
wwv_flow_imp.g_varchar2_table(17) := '20202020202020696E7075742E76616C7565203D2022223B0A2020202020202020202020207365742822776F726B696E67222C206F70742E6D657373616765732E776F726B696E67293B0A202020202020202020202020747279207B0A20202020202020202020202020202020636F6E73742063203D20617761697420617065782E7365727665722E706C7567696E286F70742E616A617849642C207B7D2C207B2064617461547970653A20226A736F6E22207D293B0A2020202020202020202020202020202063';
wwv_flow_imp.g_varchar2_table(18) := '6F6E7374207430203D20706572666F726D616E63652E6E6F7728293B0A202020202020202020202020202020206C6574206E3B0A20202020202020202020202020202020747279207B0A20202020202020202020202020202020202020206E203D20617761697420696E576F726B65722863293B0A202020202020202020202020202020207D20636174636820286529207B0A20202020202020202020202020202020202020206E203D20617761697420736F6C766528632E6368616C6C656E67652C20632E7361';
wwv_flow_imp.g_varchar2_table(19) := '6C742C20632E6D61786E756D6265722C20302C202829203D3E2066616C7365293B0A202020202020202020202020202020207D0A20202020202020202020202020202020696620286E203D3D3D206E756C6C207C7C206E203D3D3D20756E646566696E656429207B0A20202020202020202020202020202020202020207468726F77206E6577204572726F7228226E6F20736F6C7574696F6E22293B0A202020202020202020202020202020207D0A20202020202020202020202020202020696E7075742E76616C';
wwv_flow_imp.g_varchar2_table(20) := '7565203D207061796C6F616428632C206E2C204D6174682E726F756E6428706572666F726D616E63652E6E6F772829202D20743029293B0A202020202020202020202020202020207365742822646F6E65222C206F70742E6D657373616765732E646F6E65293B0A20202020202020202020202020202020617065782E6A517565727928696E707574292E7472696767657228226368616E676522293B0A2020202020202020202020207D20636174636820286529207B0A20202020202020202020202020202020';
wwv_flow_imp.g_varchar2_table(21) := '73657428226572726F72222C206F70742E6D657373616765732E6572726F72293B0A2020202020202020202020207D2066696E616C6C79207B0A2020202020202020202020202020202072756E6E696E67203D2066616C73653B0A2020202020202020202020207D0A20202020202020207D0A0A2020202020202020626F782E6164644576656E744C697374656E65722822636C69636B222C2072756E293B0A0A20202020202020202F2F204120736F6C7574696F6E2069732073696E676C652D7573652E205768';
wwv_flow_imp.g_varchar2_table(22) := '656E207468652070616765206973207375626D697474656420776974686F757420612072656C6F61640A20202020202020202F2F2028415045582073686F77732076616C69646174696F6E206572726F727320696E6C696E65292C207468652073656E742076616C7565206973207370656E742C20736F2073746172740A20202020202020202F2F206F766572206F6E636520746865207265717565737420686173206265656E206275696C742E0A2020202020202020617065782E6A517565727928617065782E';
wwv_flow_imp.g_varchar2_table(23) := '6750616765436F6E7465787424292E6F6E282261706578706167657375626D6974222C2066756E6374696F6E202829207B0A20202020202020202020202073657454696D656F75742866756E6374696F6E202829207B0A202020202020202020202020202020206966202872756E6E696E6729207B0A202020202020202020202020202020202020202072657475726E3B0A202020202020202020202020202020207D0A20202020202020202020202020202020736574282269646C65222C206F70742E6D657373';
wwv_flow_imp.g_varchar2_table(24) := '616765732E69646C65293B0A20202020202020202020202020202020696E7075742E76616C7565203D2022223B0A20202020202020202020202020202020696620286F70742E6175746F29207B0A202020202020202020202020202020202020202072756E28293B0A202020202020202020202020202020207D0A2020202020202020202020207D2C2030293B0A20202020202020207D293B0A2020202020202020617065782E6974656D2E637265617465286974656D49642C207B0A2020202020202020202020';
wwv_flow_imp.g_varchar2_table(25) := '2073657456616C75653A2066756E6374696F6E202829207B7D2C202F2F207468652076616C7565206F6E6C7920636F6D65732066726F6D206120736F6C766564206368616C6C656E67650A20202020202020202020202069734368616E6765643A2066756E6374696F6E202829207B2072657475726E2066616C73653B207D2C0A2020202020202020202020207265696E69743A2066756E6374696F6E202829207B20736574282269646C65222C206F70742E6D657373616765732E69646C65293B20696E707574';
wwv_flow_imp.g_varchar2_table(26) := '2E76616C7565203D2022223B207D0A20202020202020207D293B0A2020202020202020696620286F70742E6175746F29207B0A20202020202020202020202072756E28293B0A20202020202020207D0A202020207D0A0A2020202072657475726E207B20696E69743A20696E69742C20736F6C76653A20736F6C76652C207061796C6F61643A207061796C6F6164207D3B0A7D2928293B0A';
end;
/
begin
wwv_flow_imp_shared.create_plugin_file(
 p_id=>wwv_flow_imp.id(72118400000001)
,p_plugin_id=>wwv_flow_imp.id(72118400000000)
,p_file_name=>'altcha.js'
,p_mime_type=>'text/javascript'
,p_file_charset=>'utf-8'
,p_file_content=>wwv_flow_imp.varchar2_to_blob(wwv_flow_imp.g_varchar2_table)
);
end;
/
begin
wwv_flow_imp.g_varchar2_table := wwv_flow_imp.empty_varchar2_table;
wwv_flow_imp.g_varchar2_table(1) := '2F2A20414C544348412070726F6F662D6F662D776F726B206974656D20706C75672D696E3A20556E6976657273616C205468656D6520667269656E646C792C206C6967687420616E64206461726B202A2F0A2E612D416C74636861207B0A20202020646973706C61793A20696E6C696E652D666C65783B0A20202020616C69676E2D6974656D733A2063656E7465723B0A202020206761703A20313070783B0A2020202070616464696E673A203130707820313470783B0A20202020626F726465723A2031707820';
wwv_flow_imp.g_varchar2_table(2) := '736F6C696420766172282D2D75742D6669656C642D626F726465722D636F6C6F722C2023633263326332293B0A20202020626F726465722D7261646975733A20766172282D2D75742D6669656C642D626F726465722D7261646975732C20367078293B0A202020206261636B67726F756E643A20766172282D2D75742D6669656C642D6261636B67726F756E642D636F6C6F722C2023666666293B0A20202020636F6C6F723A20766172282D2D75742D626F64792D746578742D636F6C6F722C2023313931393139';
wwv_flow_imp.g_varchar2_table(3) := '293B0A20202020666F6E742D73697A653A20313470783B0A202020206D696E2D77696474683A2032363070783B0A7D0A2E612D416C746368612D626F78207B0A2020202077696474683A20323270783B0A202020206865696768743A20323270783B0A20202020666C65783A2030203020323270783B0A20202020626F726465723A2032707820736F6C69642063757272656E74436F6C6F723B0A20202020626F726465722D7261646975733A203470783B0A202020206261636B67726F756E643A207472616E73';
wwv_flow_imp.g_varchar2_table(4) := '706172656E743B0A2020202070616464696E673A20303B0A20202020637572736F723A20706F696E7465723B0A20202020706F736974696F6E3A2072656C61746976653B0A202020206F7061636974793A202E37353B0A7D0A2E612D416C746368612D626F783A666F6375732D76697369626C65207B206F75746C696E653A2032707820736F6C696420766172282D2D75742D666F6375732D6F75746C696E652D636F6C6F722C2023323537646530293B206F75746C696E652D6F66667365743A203270783B207D';
wwv_flow_imp.g_varchar2_table(5) := '0A2E612D416C746368612D626F783A64697361626C6564207B20637572736F723A2064656661756C743B207D0A2E612D416C746368615B646174612D73746174653D22776F726B696E67225D202E612D416C746368612D6D61726B207B0A20202020706F736974696F6E3A206162736F6C7574653B20696E7365743A203270783B0A20202020626F726465723A2032707820736F6C69642063757272656E74436F6C6F723B20626F726465722D72696768742D636F6C6F723A207472616E73706172656E743B2062';
wwv_flow_imp.g_varchar2_table(6) := '6F726465722D7261646975733A203530253B0A20202020616E696D6174696F6E3A20612D416C746368612D7370696E202E3873206C696E65617220696E66696E6974653B0A7D0A2E612D416C746368615B646174612D73746174653D22646F6E65225D202E612D416C746368612D626F78207B206261636B67726F756E643A20233061616332333B20626F726465722D636F6C6F723A20233061616332333B206F7061636974793A20313B207D0A2E612D416C746368615B646174612D73746174653D22646F6E65';
wwv_flow_imp.g_varchar2_table(7) := '225D202E612D416C746368612D6D61726B207B0A20202020706F736974696F6E3A206162736F6C7574653B206C6566743A203670783B20746F703A203270783B2077696474683A203670783B206865696768743A20313170783B0A20202020626F726465723A20736F6C696420236666663B20626F726465722D77696474683A2030203270782032707820303B207472616E73666F726D3A20726F74617465283435646567293B0A7D0A2E612D416C746368615B646174612D73746174653D226572726F72225D20';
wwv_flow_imp.g_varchar2_table(8) := '2E612D416C746368612D626F78207B20626F726465722D636F6C6F723A20236463336333643B206F7061636974793A20313B207D0A2E612D416C746368615B646174612D73746174653D226572726F72225D202E612D416C746368612D737461747573207B20636F6C6F723A20236463336333643B207D0A2E612D416C746368612D737461747573207B20666C65783A20313B207D0A2E612D416C746368612D6C696E6B207B20666F6E742D73697A653A20313170783B20636F6C6F723A20696E68657269743B20';
wwv_flow_imp.g_varchar2_table(9) := '6F7061636974793A202E363B20746578742D6465636F726174696F6E3A206E6F6E653B207D0A406B65796672616D657320612D416C746368612D7370696E207B20746F207B207472616E73666F726D3A20726F7461746528333630646567293B207D207D0A406D656469612028707265666572732D726564756365642D6D6F74696F6E3A2072656475636529207B0A202020202E612D416C746368615B646174612D73746174653D22776F726B696E67225D202E612D416C746368612D6D61726B207B20616E696D';
wwv_flow_imp.g_varchar2_table(10) := '6174696F6E3A206E6F6E653B20626F726465722D72696768742D636F6C6F723A2063757272656E74436F6C6F723B206F7061636974793A202E353B207D0A7D0A';
end;
/
begin
wwv_flow_imp_shared.create_plugin_file(
 p_id=>wwv_flow_imp.id(72118400000002)
,p_plugin_id=>wwv_flow_imp.id(72118400000000)
,p_file_name=>'altcha.css'
,p_mime_type=>'text/css'
,p_file_charset=>'utf-8'
,p_file_content=>wwv_flow_imp.varchar2_to_blob(wwv_flow_imp.g_varchar2_table)
);
end;
/
prompt --application/end_environment
begin
wwv_flow_imp.import_end(p_auto_install_sup_obj => nvl(wwv_flow_application_install.get_auto_install_sup_obj, false));
commit;
end;
/
set verify on feedback on define on
prompt  ...done
