-- Replay protection for the ALTCHA item plug-in. Run once in the
-- application's parsing schema. Each accepted solution's signature is stored
-- until its challenge expires, so the same solution cannot be submitted twice.
create table altcha_used (
    signature  varchar2(64) not null,
    expires_at number       not null,
    used_at    timestamp    default systimestamp not null,
    constraint altcha_used_pk primary key (signature)
);

-- Rows are useless after expiry. Remove them daily, for example:
-- begin
--   dbms_scheduler.create_job(
--     job_name        => 'ALTCHA_USED_PURGE',
--     job_type        => 'PLSQL_BLOCK',
--     job_action      => 'begin delete from altcha_used
--                          where expires_at < (cast(sys_extract_utc(systimestamp) as date) - date ''1970-01-01'') * 86400;
--                          commit; end;',
--     repeat_interval => 'FREQ=DAILY',
--     enabled         => true);
-- end;
-- /
