-- DieselLog VTC portal: Supabase Auth-backed data model and row-level security.
-- Safe to rerun after a partial application of this migration.
-- Apply in the Supabase SQL Editor. Never put a service-role key in the browser.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '' check (char_length(display_name) <= 40),
  handle text not null unique check (handle ~ '^[a-z0-9_-]{2,24}$'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.vtcs (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 60),
  tag text not null check (tag ~ '^[A-Z0-9]{1,8}$'),
  description text not null default '' check (char_length(description) <= 600),
  logo_url text not null default '' check (char_length(logo_url) <= 2048),
  owner_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create unique index if not exists vtcs_tag_upper_unique on public.vtcs (upper(tag));
create unique index if not exists one_vtc_per_owner on public.vtcs (owner_id);

create table if not exists public.vtc_memberships (
  id uuid primary key default gen_random_uuid(),
  vtc_id uuid not null references public.vtcs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'member' check (role in ('owner', 'member')),
  created_at timestamptz not null default now(),
  unique (user_id),
  unique (vtc_id, user_id)
);

create table if not exists public.vtc_applications (
  id uuid primary key default gen_random_uuid(),
  vtc_id uuid not null references public.vtcs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  message text not null default '' check (char_length(message) <= 500),
  status text not null default 'Pending' check (status in ('Pending', 'Approved', 'Declined')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create unique index if not exists one_pending_application_per_vtc_user
  on public.vtc_applications (vtc_id, user_id) where status = 'Pending';

create table if not exists public.completed_jobs (
  id uuid primary key default gen_random_uuid(),
  vtc_id uuid not null references public.vtcs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  driver_name text not null default '' check (char_length(driver_name) <= 40),
  game text not null default '' check (char_length(game) <= 80),
  delivery_date date not null default current_date,
  origin text not null check (char_length(origin) between 1 and 80),
  destination text not null check (char_length(destination) between 1 and 80),
  cargo text not null default '' check (char_length(cargo) <= 100),
  miles numeric(10,1) not null default 0 check (miles >= 0),
  created_at timestamptz not null default now()
);

create table if not exists public.expenses (
  id uuid primary key default gen_random_uuid(),
  vtc_id uuid not null references public.vtcs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  driver_name text not null default '' check (char_length(driver_name) <= 40),
  expense_type text not null check (char_length(expense_type) between 1 and 80),
  amount numeric(12,2) not null check (amount >= 0),
  expense_date date not null default current_date,
  route text not null default '' check (char_length(route) <= 100),
  note text not null default '' check (char_length(note) <= 400),
  created_at timestamptz not null default now()
);

create table if not exists public.safety_reports (
  id uuid primary key default gen_random_uuid(),
  vtc_id uuid not null references public.vtcs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  driver_name text not null default '' check (char_length(driver_name) <= 40),
  report_type text not null check (report_type in ('Accident report', 'Police ticket report')),
  report_date date not null default current_date,
  place text not null check (char_length(place) between 1 and 100),
  details text not null check (char_length(details) between 1 and 500),
  ticket_cost numeric(12,2) check (ticket_cost is null or ticket_cost >= 0),
  created_at timestamptz not null default now()
);

create or replace function public.touch_updated_at()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

create or replace function public.is_vtc_owner(target_vtc uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.vtcs v
    where v.id = target_vtc and v.owner_id = (select auth.uid())
  );
$$;

create or replace function public.is_vtc_member(target_vtc uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.vtc_memberships m
    where m.vtc_id = target_vtc and m.user_id = (select auth.uid())
  );
$$;

create or replace function public.add_vtc_owner_membership()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.vtc_memberships (vtc_id, user_id, role)
  values (new.id, new.owner_id, 'owner');
  return new;
end;
$$;

create or replace function public.add_member_after_approval()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.status = 'Approved' and old.status is distinct from new.status then
    insert into public.vtc_memberships (vtc_id, user_id, role)
    values (new.vtc_id, new.user_id, 'member')
    on conflict (user_id) do nothing;
  end if;
  return new;
end;
$$;

create or replace function public.protect_application_identity()
returns trigger language plpgsql set search_path = '' as $$
begin
  if new.vtc_id is distinct from old.vtc_id
     or new.user_id is distinct from old.user_id
     or new.message is distinct from old.message
     or new.created_at is distinct from old.created_at then
    raise exception 'Application details cannot be changed after submission';
  end if;
  new.updated_at := now();
  return new;
end;
$$;

create or replace function public.create_profile_for_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  requested_handle text;
  safe_handle text;
begin
  requested_handle := lower(coalesce(new.raw_user_meta_data ->> 'handle', split_part(new.email, '@', 1), 'driver'));
  safe_handle := left(regexp_replace(requested_handle, '[^a-z0-9_-]', '', 'g'), 17);
  if length(safe_handle) < 2 then safe_handle := 'driver'; end if;
  insert into public.profiles (id, display_name, handle)
  values (
    new.id,
    left(coalesce(new.raw_user_meta_data ->> 'display_name', ''), 40),
    safe_handle || '-' || left(replace(new.id::text, '-', ''), 6)
  );
  return new;
end;
$$;

-- Drop first so a retry after partial execution does not fail on existing triggers.
drop trigger if exists profiles_touch_updated_at on public.profiles;
drop trigger if exists vtcs_touch_updated_at on public.vtcs;
drop trigger if exists applications_touch_updated_at on public.vtc_applications;
drop trigger if exists vtcs_create_owner_membership on public.vtcs;
drop trigger if exists applications_add_membership on public.vtc_applications;
drop trigger if exists auth_user_create_profile on auth.users;

create trigger profiles_touch_updated_at before update on public.profiles
  for each row execute function public.touch_updated_at();
create trigger vtcs_touch_updated_at before update on public.vtcs
  for each row execute function public.touch_updated_at();
create trigger applications_touch_updated_at before update on public.vtc_applications
  for each row execute function public.protect_application_identity();
create trigger vtcs_create_owner_membership after insert on public.vtcs
  for each row execute function public.add_vtc_owner_membership();
create trigger applications_add_membership after update on public.vtc_applications
  for each row execute function public.add_member_after_approval();
create trigger auth_user_create_profile after insert on auth.users
  for each row execute function public.create_profile_for_new_user();

alter table public.profiles enable row level security;
alter table public.vtcs enable row level security;
alter table public.vtc_memberships enable row level security;
alter table public.vtc_applications enable row level security;
alter table public.completed_jobs enable row level security;
alter table public.expenses enable row level security;
alter table public.safety_reports enable row level security;

-- Drop policies first so the script may safely be rerun after a completed or partial run.
drop policy if exists "Users can read their own profile" on public.profiles;
drop policy if exists "Users can update their own profile" on public.profiles;
drop policy if exists "Authenticated users can view VTCs" on public.vtcs;
drop policy if exists "Users can create their own VTC" on public.vtcs;
drop policy if exists "Owners can update their VTC" on public.vtcs;
drop policy if exists "Owners can delete their VTC" on public.vtcs;
drop policy if exists "Users and owners can view memberships" on public.vtc_memberships;
drop policy if exists "Owners can add members to their VTC" on public.vtc_memberships;
drop policy if exists "Owners or the member can remove membership" on public.vtc_memberships;
drop policy if exists "Applicants and VTC owners can view applications" on public.vtc_applications;
drop policy if exists "Users can apply to a VTC" on public.vtc_applications;
drop policy if exists "VTC owners can decide applications" on public.vtc_applications;
drop policy if exists "Applicants can withdraw pending applications" on public.vtc_applications;
drop policy if exists "Members can view VTC jobs" on public.completed_jobs;
drop policy if exists "Members can submit their own jobs" on public.completed_jobs;
drop policy if exists "Owners can delete VTC jobs" on public.completed_jobs;
drop policy if exists "Members can view VTC expenses" on public.expenses;
drop policy if exists "Members can submit their own expenses" on public.expenses;
drop policy if exists "Owners can delete VTC expenses" on public.expenses;
drop policy if exists "Members can view VTC safety reports" on public.safety_reports;
drop policy if exists "Members can submit their own safety reports" on public.safety_reports;
drop policy if exists "Owners can delete VTC safety reports" on public.safety_reports;

create policy "Users can read their own profile" on public.profiles
  for select to authenticated using (id = (select auth.uid()));
create policy "Users can update their own profile" on public.profiles
  for update to authenticated using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

create policy "Authenticated users can view VTCs" on public.vtcs
  for select to authenticated using (true);
create policy "Users can create their own VTC" on public.vtcs
  for insert to authenticated with check (owner_id = (select auth.uid()));
create policy "Owners can update their VTC" on public.vtcs
  for update to authenticated using (owner_id = (select auth.uid()))
  with check (owner_id = (select auth.uid()));
create policy "Owners can delete their VTC" on public.vtcs
  for delete to authenticated using (owner_id = (select auth.uid()));

create policy "Users and owners can view memberships" on public.vtc_memberships
  for select to authenticated using (user_id = (select auth.uid()) or public.is_vtc_owner(vtc_id));
create policy "Owners can add members to their VTC" on public.vtc_memberships
  for insert to authenticated with check (
    role = 'member' and public.is_vtc_owner(vtc_id)
    and exists (
      select 1 from public.vtc_applications a
      where a.vtc_id = vtc_memberships.vtc_id
        and a.user_id = vtc_memberships.user_id and a.status = 'Approved'
    )
  );
create policy "Owners or the member can remove membership" on public.vtc_memberships
  for delete to authenticated using (public.is_vtc_owner(vtc_id) or user_id = (select auth.uid()));

create policy "Applicants and VTC owners can view applications" on public.vtc_applications
  for select to authenticated using (user_id = (select auth.uid()) or public.is_vtc_owner(vtc_id));
create policy "Users can apply to a VTC" on public.vtc_applications
  for insert to authenticated with check (
    user_id = (select auth.uid()) and status = 'Pending'
    and not public.is_vtc_member(vtc_id)
  );
create policy "VTC owners can decide applications" on public.vtc_applications
  for update to authenticated using (public.is_vtc_owner(vtc_id))
  with check (public.is_vtc_owner(vtc_id));
create policy "Applicants can withdraw pending applications" on public.vtc_applications
  for delete to authenticated using (user_id = (select auth.uid()) and status = 'Pending');

create policy "Members can view VTC jobs" on public.completed_jobs
  for select to authenticated using (public.is_vtc_member(vtc_id));
create policy "Members can submit their own jobs" on public.completed_jobs
  for insert to authenticated with check (user_id = (select auth.uid()) and public.is_vtc_member(vtc_id));
create policy "Owners can delete VTC jobs" on public.completed_jobs
  for delete to authenticated using (public.is_vtc_owner(vtc_id));

create policy "Members can view VTC expenses" on public.expenses
  for select to authenticated using (public.is_vtc_member(vtc_id));
create policy "Members can submit their own expenses" on public.expenses
  for insert to authenticated with check (user_id = (select auth.uid()) and public.is_vtc_member(vtc_id));
create policy "Owners can delete VTC expenses" on public.expenses
  for delete to authenticated using (public.is_vtc_owner(vtc_id));

create policy "Members can view VTC safety reports" on public.safety_reports
  for select to authenticated using (public.is_vtc_member(vtc_id));
create policy "Members can submit their own safety reports" on public.safety_reports
  for insert to authenticated with check (user_id = (select auth.uid()) and public.is_vtc_member(vtc_id));
create policy "Owners can delete VTC safety reports" on public.safety_reports
  for delete to authenticated using (public.is_vtc_owner(vtc_id));

grant usage on schema public to authenticated;
grant select, update on public.profiles to authenticated;
grant select, insert, update, delete on public.vtcs to authenticated;
grant select, insert, delete on public.vtc_memberships to authenticated;
grant select, insert, update, delete on public.vtc_applications to authenticated;
grant select, insert, delete on public.completed_jobs to authenticated;
grant select, insert, delete on public.expenses to authenticated;
grant select, insert, delete on public.safety_reports to authenticated;
