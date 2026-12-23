-- Steadfast Electric signing links. Same design as the Icon Electric tables, kept fully apart from them:
-- nothing here reads or writes public.sign_requests, public.sign_files or public.mail_links.
-- Clients reach only the four functions below, with the token from their link. The tables are closed to the public API.

create table public.sf_sign_requests (
  token text primary key default encode(extensions.gen_random_bytes(24),'hex'),
  doc_uid text not null,
  job_no text not null,
  doc jsonb not null,
  status text not null default 'sent' check (status in ('sent','signed','void')),
  created_at timestamptz not null default now(),
  viewed_at timestamptz,
  signed_at timestamptz,
  signer_name text,
  signer_date text,
  signature text,
  signer_agent text,
  synced_at timestamptz
);
create index sf_sign_requests_doc_uid_idx on public.sf_sign_requests (doc_uid);

create table public.sf_sign_files (
  token text not null references public.sf_sign_requests(token) on delete cascade,
  idx int not null,
  part int not null,
  name text not null default '',
  data text not null,
  primary key (token, idx, part)
);

create table public.sf_mail_links (
  id text primary key default encode(extensions.gen_random_bytes(9),'hex'),
  job_no text,
  to_addr text not null default '',
  subject text not null default '',
  body text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.sf_sign_requests enable row level security;
alter table public.sf_sign_files enable row level security;
alter table public.sf_mail_links enable row level security;
revoke all on public.sf_sign_requests, public.sf_sign_files, public.sf_mail_links from public, anon, authenticated;

create function public.sf_get_sign_request(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.sf_sign_requests;
begin
  if p_token is null or length(p_token) not between 32 and 64 then return jsonb_build_object('status','missing'); end if;
  select * into r from public.sf_sign_requests where token = p_token;
  if not found then return jsonb_build_object('status','missing'); end if;
  if r.status = 'void' then return jsonb_build_object('status','void','job_no',r.job_no); end if;
  if r.viewed_at is null then update public.sf_sign_requests set viewed_at = now() where token = p_token; end if;
  return jsonb_build_object('status',r.status,'job_no',r.job_no,'doc',r.doc,'signed_at',r.signed_at,
    'signer_name',r.signer_name,'signer_date',r.signer_date,'signature',r.signature);
end $$;

create function public.sf_submit_signature(p_token text, p_name text, p_signature text, p_agent text default null) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.sf_sign_requests; cur text;
begin
  if p_name is null or length(trim(p_name)) not between 2 and 120 then return jsonb_build_object('ok',false,'error','name'); end if;
  if p_signature is null or p_signature not like 'data:image/png;base64,%' or length(p_signature) > 400000 then
    return jsonb_build_object('ok',false,'error','signature'); end if;
  update public.sf_sign_requests set status='signed', signed_at=now(), signer_name=trim(p_name),
    signer_date=to_char(now() at time zone 'America/New_York','YYYY-MM-DD'), signature=p_signature, signer_agent=left(p_agent,300)
    where token = p_token and status = 'sent' returning * into r;
  if not found then
    select status into cur from public.sf_sign_requests where token = p_token;
    return jsonb_build_object('ok',false,'error',coalesce(cur,'missing'));
  end if;
  return jsonb_build_object('ok',true,'signed_at',r.signed_at,'signer_date',r.signer_date);
end $$;

create function public.sf_get_sign_file(p_token text, p_idx int) returns json
language sql security definer set search_path = '' as $$
  select json_build_object('name',min(f.name),'data',string_agg(f.data,'' order by f.part))
  from public.sf_sign_files f join public.sf_sign_requests r on r.token = f.token
  where f.token = p_token and f.idx = p_idx and r.status in ('sent','signed') having count(*) > 0
$$;

create function public.sf_get_mail_link(p_id text) returns json
language sql security definer set search_path = '' as $$
  select json_build_object('to',to_addr,'subject',subject,'body',body)
  from public.sf_mail_links where id = p_id and updated_at > now() - interval '14 days'
$$;

revoke all on function public.sf_get_sign_request(text), public.sf_submit_signature(text,text,text,text),
  public.sf_get_sign_file(text,int), public.sf_get_mail_link(text) from public;
grant execute on function public.sf_get_sign_request(text), public.sf_submit_signature(text,text,text,text),
  public.sf_get_sign_file(text,int), public.sf_get_mail_link(text) to anon, authenticated;
