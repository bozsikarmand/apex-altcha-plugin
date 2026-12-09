-- Hungarian texts for the ALTCHA item plug-in, as application text messages.
-- Usage (SQLcl or SQL*Plus, as the workspace's parsing schema):
--   @install/messages_hu.sql <application id>
-- For another language copy this file and change p_language and the texts.
set define '&' verify off
declare
    l_app number := to_number('&1');
    procedure put (p_name in varchar2, p_text in varchar2) is
    begin
        for r in (select translation_entry_id from apex_application_translations
                   where application_id = l_app and translatable_message = 'DEV_ARMANDS_ALTCHA.' || p_name
                     and language_code = 'hu') loop
            apex_lang.delete_message(p_id => r.translation_entry_id);
        end loop;
        apex_lang.create_message(p_application_id => l_app, p_name => 'DEV_ARMANDS_ALTCHA.' || p_name,
                                 p_language => 'hu', p_message_text => p_text);
    end put;
begin
    put('IDLE',     'Nem vagyok robot');
    put('WORKING',  'Ellenőrzés…');
    put('DONE',     'Ellenőrizve');
    put('ERROR',    'Az ellenőrzés nem sikerült. Kattintson az újrapróbáláshoz.');
    put('REQUIRED', 'Kérjük, végezze el az ellenőrzést.');
    put('EXPIRED',  'Az ellenőrzés lejárt. Kérjük, ellenőrizze újra.');
    put('INVALID',  'Az ellenőrzés sikertelen. Kérjük, ellenőrizze újra.');
    commit;
end;
/
