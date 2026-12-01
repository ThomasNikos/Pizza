-- Shared state for the Pizza app. It lives in the same Supabase project as Barber
-- ("barber", ref miaaynxgowqyyivtdnhs), in its own pizza_* tables and functions.
-- The browser encrypts the state with the shared data key from .secrets.json; the server
-- only stores ciphertext. Each user has a personal write token; the server stores only
-- sha256(token) in pizza_users (build.mjs prints the statement that syncs it).

create extension if not exists pgcrypto with schema extensions;

create table public.pizza_state (
  id text primary key default 'main',
  data text not null,
  version integer not null default 1,
  updated_by text,
  updated_at timestamptz not null default now()
);

create table public.pizza_users (
  name text primary key,
  token_hash text not null unique,
  created_at timestamptz not null default now()
);

create table public.pizza_log (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  user_name text not null,
  kind text not null,
  summary text,
  snapshot text
);
create index pizza_log_at_idx on public.pizza_log (at desc);

alter table public.pizza_state enable row level security;
alter table public.pizza_users enable row level security;
alter table public.pizza_log enable row level security;
revoke all on public.pizza_state, public.pizza_users, public.pizza_log from anon, authenticated;

create or replace function public._pizza_user(p_token text)
returns text language sql stable security definer set search_path = '' as $$
  select name from public.pizza_users where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex');
$$;

create or replace function public.pizza_load()
returns json language sql security definer set search_path = '' as $$
  select json_build_object('data', s.data, 'version', s.version, 'updated_by', s.updated_by, 'updated_at', s.updated_at)
  from public.pizza_state s where s.id = 'main';
$$;

create or replace function public.pizza_login(p_token text)
returns json language plpgsql security definer set search_path = '' as $$
declare v_user text := public._pizza_user(p_token);
begin
  if v_user is null then raise exception 'forbidden' using errcode = '42501'; end if;
  insert into public.pizza_log (user_name, kind) values (v_user, 'login');
  return json_build_object('user', v_user);
end;
$$;

create or replace function public.pizza_save(p_token text, p_data text, p_version integer, p_log text)
returns json language plpgsql security definer set search_path = '' as $$
declare
  v_user text := public._pizza_user(p_token);
  v_cur public.pizza_state;
  v_ver integer;
begin
  if v_user is null then raise exception 'forbidden' using errcode = '42501'; end if;
  if length(p_data) > 2000000 or length(coalesce(p_log, '')) > 200000 then raise exception 'too large'; end if;

  select * into v_cur from public.pizza_state where id = 'main' for update;
  if v_cur.id is null then
    insert into public.pizza_state (id, data, version, updated_by) values ('main', p_data, 1, v_user);
    v_ver := 1;
  elsif p_version is distinct from v_cur.version then
    return json_build_object('ok', false, 'conflict', true, 'version', v_cur.version);
  else
    v_ver := v_cur.version + 1;
    update public.pizza_state set data = p_data, version = v_ver, updated_by = v_user, updated_at = now() where id = 'main';
  end if;

  insert into public.pizza_log (user_name, kind, summary, snapshot) values (v_user, 'change', p_log, p_data);
  -- keep full snapshots only for the latest 300 changes
  update public.pizza_log set snapshot = null
   where kind = 'change' and snapshot is not null
     and id < (select id from public.pizza_log where kind = 'change' order by id desc offset 299 limit 1);
  return json_build_object('ok', true, 'version', v_ver, 'user', v_user);
end;
$$;

create or replace function public.pizza_log_list(p_token text, p_limit integer default 150)
returns json language plpgsql stable security definer set search_path = '' as $$
begin
  if public._pizza_user(p_token) is null then raise exception 'forbidden' using errcode = '42501'; end if;
  return coalesce((select json_agg(t order by t.at desc) from (
    select id, at, user_name, kind, summary, snapshot is not null as has_snapshot
    from public.pizza_log order by at desc limit least(greatest(p_limit, 1), 500)) t), '[]'::json);
end;
$$;

create or replace function public.pizza_log_get(p_token text, p_id bigint)
returns json language plpgsql stable security definer set search_path = '' as $$
begin
  if public._pizza_user(p_token) is null then raise exception 'forbidden' using errcode = '42501'; end if;
  return (select json_build_object('id', id, 'at', at, 'user_name', user_name, 'snapshot', snapshot) from public.pizza_log where id = p_id);
end;
$$;

revoke all on function public._pizza_user(text) from public, anon, authenticated;
revoke all on function public.pizza_load() from public;
revoke all on function public.pizza_login(text) from public;
revoke all on function public.pizza_save(text, text, integer, text) from public;
revoke all on function public.pizza_log_list(text, integer) from public;
revoke all on function public.pizza_log_get(text, bigint) from public;
grant execute on function public.pizza_load() to anon, authenticated;
grant execute on function public.pizza_login(text) to anon, authenticated;
grant execute on function public.pizza_save(text, text, integer, text) to anon, authenticated;
grant execute on function public.pizza_log_list(text, integer) to anon, authenticated;
grant execute on function public.pizza_log_get(text, bigint) to anon, authenticated;
