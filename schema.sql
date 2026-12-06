-- Цветочный магазин: схема базы Supabase
-- Таблицы: products (товары), orders (заказы), admins (кто может управлять)

create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 120),
  description text not null default '' check (char_length(description) <= 2000),
  price integer not null check (price >= 0),
  category text not null default 'Букеты' check (char_length(category) <= 60),
  images text[] not null default '{}',
  in_stock boolean not null default true,
  is_published boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  customer_name text not null check (char_length(customer_name) between 1 and 100),
  phone text not null check (char_length(phone) between 5 and 30),
  delivery_type text not null default 'pickup' check (delivery_type in ('pickup', 'delivery')),
  address text not null default '' check (char_length(address) <= 300),
  comment text not null default '' check (char_length(comment) <= 1000),
  items jsonb not null check (jsonb_typeof(items) = 'array'),
  total integer not null check (total >= 0),
  status text not null default 'new' check (status in ('new', 'confirmed', 'ready', 'done', 'cancelled'))
);

create table if not exists public.admins (
  user_id uuid primary key references auth.users (id) on delete cascade
);

alter table public.products enable row level security;
alter table public.orders enable row level security;
alter table public.admins enable row level security; -- без политик: читать может только функция is_admin()

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (select 1 from public.admins where user_id = (select auth.uid()));
$$;

revoke execute on function public.is_admin() from public;
grant execute on function public.is_admin() to anon, authenticated;

-- Товары: покупатели видят только опубликованные, владелец — всё и может менять
create policy "products read" on public.products
  for select to anon, authenticated
  using (is_published or public.is_admin());

create policy "products admin write" on public.products
  for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- Заказы: любой посетитель может создать новый, видит и меняет только владелец
create policy "orders create" on public.orders
  for insert to anon, authenticated
  with check (status = 'new');

create policy "orders admin all" on public.orders
  for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- Хранилище фото цветов: читать может любой, загружать и удалять только владелец
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('flowers', 'flowers', true, 5242880, array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do nothing;

create policy "flowers upload" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'flowers' and public.is_admin());

create policy "flowers update" on storage.objects
  for update to authenticated
  using (bucket_id = 'flowers' and public.is_admin());

create policy "flowers delete" on storage.objects
  for delete to authenticated
  using (bucket_id = 'flowers' and public.is_admin());

-- Права ролей на таблицы (в новых проектах Supabase их нужно выдавать явно)
grant usage on schema public to anon, authenticated;
grant select on public.products to anon, authenticated;
grant insert, update, delete on public.products to authenticated;
grant insert on public.orders to anon;
grant select, insert, update, delete on public.orders to authenticated;
