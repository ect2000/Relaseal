begin;
create table public.leads (
 id uuid primary key default gen_random_uuid(),
 name text not null check (char_length(name) between 2 and 120),
 email text not null check (char_length(email) <= 254),
 company text not null check (char_length(company) between 2 and 180),
 product_url text not null check (char_length(product_url) <= 2048),
 product_type text not null,
 message text not null default '' check (char_length(message) <= 4000),
 source text not null check (source in ('pilot','scanner')),
 utm_source text, utm_medium text, utm_campaign text, utm_content text, referrer text,
 privacy_acknowledged_at timestamptz not null,
 created_at timestamptz not null default now()
);
alter table public.leads enable row level security;
revoke all on public.leads from anon, authenticated;
grant insert, select, delete on public.leads to service_role;
create table public.lead_rate_limits (key text primary key, count integer not null, expires_at timestamptz not null);
alter table public.lead_rate_limits enable row level security;
revoke all on public.lead_rate_limits from anon, authenticated;
create function public.consume_lead_quota(bucket_key text) returns boolean
language plpgsql security definer set search_path=public,pg_temp as $$
declare n integer;
begin
 delete from public.lead_rate_limits where expires_at < now();
 insert into public.lead_rate_limits(key,count,expires_at) values(bucket_key,1,now()+interval '1 hour')
 on conflict(key) do update set count=lead_rate_limits.count+1 returning count into n;
 return n <= 5;
end; $$;
revoke all on function public.consume_lead_quota(text) from public, anon, authenticated;
grant execute on function public.consume_lead_quota(text) to service_role;
commit;
