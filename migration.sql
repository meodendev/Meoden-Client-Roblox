create extension if not exists "pgcrypto";

create table profiles (
  id uuid primary key default gen_random_uuid(),
  email text unique not null,
  password_hash text not null,
  role text not null default 'user' check (role in ('user', 'admin')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table clients (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  description text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table client_links (
  id uuid primary key default gen_random_uuid(),
  client_id uuid not null references clients(id) on delete cascade,
  platform text not null,
  url text not null,
  created_at timestamptz not null default now()
);

create table scripts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references profiles(id) on delete cascade,
  client_id uuid references clients(id) on delete set null,
  title text not null,
  content text,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- ====== RLS ======
alter table profiles enable row level security;
alter table clients enable row level security;
alter table client_links enable row level security;
alter table scripts enable row level security;

-- profiles
create policy profiles_select on profiles for select using (
  id = current_setting('app.current_user_id')::uuid
  or exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
);
create policy profiles_update_self on profiles for update using (id = current_setting('app.current_user_id')::uuid)
  with check (id = current_setting('app.current_user_id')::uuid and role = (select role from profiles where id = id));
create policy profiles_update_admin on profiles for update using (
  exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
) with check (true);

-- clients
create policy clients_select on clients for select using (true);
create policy clients_admin on clients for insert using (
  exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
) with check (true);
create policy clients_update_admin on clients for update using (
  exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
);
create policy clients_delete_admin on clients for delete using (
  exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
);

-- client_links
create policy client_links_admin on client_links for all using (
  exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
);

-- scripts
create policy scripts_select_public on scripts for select using (status = 'approved');
create policy scripts_select_owner on scripts for select using (user_id = current_setting('app.current_user_id')::uuid);
create policy scripts_select_admin on scripts for select using (
  exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
);
create policy scripts_insert on scripts for insert with check (user_id = current_setting('app.current_user_id')::uuid);
create policy scripts_update_owner on scripts for update using (user_id = current_setting('app.current_user_id')::uuid)
  with check (user_id = current_setting('app.current_user_id')::uuid and status = (select status from scripts where id = id));
create policy scripts_update_admin on scripts for update using (
  exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
) with check (true);
create policy scripts_delete_admin on scripts for delete using (
  exists (select 1 from profiles where id = current_setting('app.current_user_id')::uuid and role = 'admin')
);
