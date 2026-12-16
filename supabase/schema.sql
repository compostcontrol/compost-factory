-- =====================================================================
--  منظومة مصنع الكمبوست – قاعدة البيانات (Supabase / PostgreSQL)
--  شغّل هذا الملف مرة واحدة كاملاً من: Supabase → SQL Editor → New query → Run
--  آمن لإعادة التشغيل (يستخدم IF NOT EXISTS / OR REPLACE)
-- =====================================================================

-- 1) حسابات المستخدمين (مرتبطة بنظام الدخول auth.users الخاص بـ Supabase)
create table if not exists public.profiles (
  id          uuid primary key references auth.users(id) on delete cascade,
  email       text not null unique,
  full_name   text not null default '',
  role        text not null check (role in ('manager','accountant','technical','foreman')),
  is_admin    boolean not null default false,   -- مسؤول النظام: ينشئ الحسابات ويعدلها
  active      boolean not null default true,    -- false = الحساب موقوف
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

-- 2) كل قيود المنظومة (الاستلام، التشوين، الخطوط، المصروفات، الإعدادات …)
--    كل قيد صف واحد: tbl = اسم الجدول في المنظومة، data = بيانات القيد (التواريخ بصيغة DD/MM/YYYY)
create table if not exists public.entries (
  id          text primary key,
  tbl         text not null,
  data        jsonb not null default '{}'::jsonb,
  entry_date  date,
  created_by  uuid default auth.uid() references auth.users(id) on delete set null,
  updated_by  uuid default auth.uid() references auth.users(id) on delete set null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists entries_tbl_idx  on public.entries (tbl);
create index if not exists entries_date_idx on public.entries (entry_date);

-- 3) صلاحيات الكتابة لكل دور (من يستطيع إضافة/تعديل/حذف قيود أي جدول)
create table if not exists public.role_table_perms (
  role text not null,
  tbl  text not null,
  primary key (role, tbl)
);
insert into public.role_table_perms (role, tbl)
select r, t from (values
  ('accountant', array['MatIn','PayLog','SalesLog','Orders','TransLog','BagLog','ExpLog','PettyLog','AbsenceLog','OvertimeLog','Req','PartLog','Config']),
  ('technical',  array['BuildLog','CareLog','UnloadLog','BlendLog','ScreenLog','PackLog','LabourLog','LoadLog','FuelLog','MachLog','MaintLog','PartLog','BatchClose','LabResults','SecMove','Req','Orders','Config']),
  ('manager',    array['Req','Config'])
  -- الملاحظ (foreman): عرض فقط – لا صلاحيات كتابة
) v(r, tbls), unnest(v.tbls) t
on conflict do nothing;

-- 4) سجل تدقيق: من غيّر ماذا ومتى
create table if not exists public.audit_log (
  id         bigint generated always as identity primary key,
  at         timestamptz not null default now(),
  user_id    uuid,
  action     text not null,
  entry_id   text,
  tbl        text,
  old_data   jsonb,
  new_data   jsonb
);

-- ---------- دوال مساعدة (security definer لتجنب التكرار داخل سياسات RLS) ----------
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid() and active
$$;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select is_admin from public.profiles where id = auth.uid() and active), false)
$$;

create or replace function public.can_write(t text) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin()
      or exists (select 1 from public.role_table_perms p where p.role = public.my_role() and p.tbl = t)
$$;

-- ---------- المشغلات (triggers) ----------
create or replace function public.touch_row() returns trigger
language plpgsql as $$
begin
  new.updated_at := now();
  if tg_table_name = 'entries' then new.updated_by := auth.uid(); end if;
  return new;
end $$;

drop trigger if exists entries_touch on public.entries;
create trigger entries_touch before update on public.entries for each row execute function public.touch_row();
drop trigger if exists profiles_touch on public.profiles;
create trigger profiles_touch before update on public.profiles for each row execute function public.touch_row();

create or replace function public.audit_entries() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.audit_log (user_id, action, entry_id, tbl, old_data, new_data)
  values (auth.uid(), tg_op, coalesce(new.id, old.id), coalesce(new.tbl, old.tbl),
          case when tg_op <> 'INSERT' then old.data end,
          case when tg_op <> 'DELETE' then new.data end);
  return coalesce(new, old);
end $$;
drop trigger if exists entries_audit on public.entries;
create trigger entries_audit after insert or update or delete on public.entries for each row execute function public.audit_entries();

-- ---------- أمان على مستوى الصفوف (RLS) ----------
alter table public.profiles         enable row level security;
alter table public.entries          enable row level security;
alter table public.role_table_perms enable row level security;
alter table public.audit_log        enable row level security;

-- profiles: كل مستخدم يرى ملفه، والمسؤول يرى ويعدل الجميع
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_admin());
drop policy if exists profiles_admin_write on public.profiles;
create policy profiles_admin_write on public.profiles for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- entries: القراءة لأي حساب مفعّل، والكتابة حسب صلاحيات الدور
drop policy if exists entries_select on public.entries;
create policy entries_select on public.entries for select to authenticated
  using (public.my_role() is not null);
drop policy if exists entries_insert on public.entries;
create policy entries_insert on public.entries for insert to authenticated
  with check (public.can_write(tbl));
drop policy if exists entries_update on public.entries;
create policy entries_update on public.entries for update to authenticated
  using (public.can_write(tbl)) with check (public.can_write(tbl));
drop policy if exists entries_delete on public.entries;
create policy entries_delete on public.entries for delete to authenticated
  using (public.can_write(tbl));

-- role_table_perms: قراءة للجميع، تعديل للمسؤول فقط
drop policy if exists perms_select on public.role_table_perms;
create policy perms_select on public.role_table_perms for select to authenticated using (true);
drop policy if exists perms_admin on public.role_table_perms;
create policy perms_admin on public.role_table_perms for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- audit_log: المسؤول فقط يقرأ (الكتابة تتم تلقائياً من المشغل)
drop policy if exists audit_admin on public.audit_log;
create policy audit_admin on public.audit_log for select to authenticated using (public.is_admin());

-- ---------- التحديث اللحظي (Realtime) لجدول القيود ----------
do $$ begin
  alter publication supabase_realtime add table public.entries;
exception when duplicate_object then null; end $$;
alter table public.entries replica identity full;

-- =====================================================================
--  بعد إنشاء أول مستخدم من لوحة Supabase (Authentication → Users → Add user)
--  شغّل السطر التالي بعد تغيير البريد والاسم ليصبح مسؤول النظام:
--
--  insert into public.profiles (id, email, full_name, role, is_admin)
--  select id, email, 'عماد عباس', 'manager', true from auth.users
--  where email = 'admin@example.com';
-- =====================================================================
