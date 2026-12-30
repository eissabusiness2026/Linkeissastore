-- ============================================================
-- تأمين مزامنة صفحة عيسى ستور
-- شغّل الكود ده مرة واحدة في Supabase → SQL Editor → New query → Run
-- بعد ما تشغّله: الكتابة على السيرفر بقت مقفولة على المفتاح السري بس.
-- ============================================================

-- 1) امتداد التشفير
create extension if not exists pgcrypto;

-- 2) جدول المفتاح السري: مفيش أي سياسة عليه، فمحدش يقدر يقراه من بره
create table if not exists public.store_secret (
  id text primary key,
  key_hash text not null
);
alter table public.store_secret enable row level security;

-- 3) دالة الكتابة الوحيدة: بتتحقق من المفتاح الأول وبعدين تحفظ
create or replace function public.save_store_data(write_key text, payload jsonb)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not exists (
    select 1 from public.store_secret
    where id = 'main' and key_hash = crypt(write_key, key_hash)
  ) then
    raise exception 'WRONG_KEY' using errcode = '28000';
  end if;

  insert into public.eissa_store_data (id, payload, updated_at)
  values ('main', payload, now())
  on conflict (id) do update
    set payload = excluded.payload,
        updated_at = now();
end;
$$;

revoke all on function public.save_store_data(text, jsonb) from public;
grant execute on function public.save_store_data(text, jsonb) to anon, authenticated;

-- 4) اقفل الكتابة المباشرة، وسيب القراءة بس عشان العملاء يشوفوا العروض
drop policy if exists "Public upsert" on public.eissa_store_data;
drop policy if exists "Public update" on public.eissa_store_data;
drop policy if exists "Public insert" on public.eissa_store_data;
drop policy if exists "Public delete" on public.eissa_store_data;

-- 5) سجّل مفتاحك السري (متغيّرش النص اللي بين العلامتين)
insert into public.store_secret (id, key_hash)
values ('main', crypt('QL7IV2T91HgorGlhuhUq78Ms9Nv9hTP2YDgm', gen_salt('bf', 12)))
on conflict (id) do update set key_hash = excluded.key_hash;

-- 6) تأكيد: لازم تطلع قراءة بس، والكتابة عن طريق الدالة
select policyname, cmd from pg_policies where tablename = 'eissa_store_data';
