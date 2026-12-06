-- CipherBox shared forms and encrypted feedback storage
-- Safe additive migration: does not alter profiles, auth users, or encryption keys.

create table if not exists public.feedback_forms (
  id text primary key,
  owner_id uuid not null references auth.users(id) on delete cascade,
  owner_username text not null,
  title text not null,
  description text not null default '',
  public_key jsonb not null,
  created_at timestamptz not null default now()
);

create table if not exists public.feedback_submissions (
  id text primary key,
  form_id text not null references public.feedback_forms(id) on delete cascade,
  stored_at timestamptz not null default now(),
  fuzzed_timestamp boolean not null default false,
  pow_nonce text,
  ciphertext text not null,
  iv text not null,
  wrapped_aes_key text not null
);

create index if not exists feedback_forms_owner_id_idx
  on public.feedback_forms(owner_id);
create index if not exists feedback_submissions_form_id_idx
  on public.feedback_submissions(form_id, stored_at desc);

alter table public.feedback_forms enable row level security;
alter table public.feedback_submissions enable row level security;

drop policy if exists "Public can read shareable form details" on public.feedback_forms;
create policy "Public can read shareable form details"
  on public.feedback_forms for select
  to anon, authenticated
  using (true);

drop policy if exists "Owners can create their own forms" on public.feedback_forms;
create policy "Owners can create their own forms"
  on public.feedback_forms for insert
  to authenticated
  with check (auth.uid() = owner_id);

drop policy if exists "Owners can read their own forms" on public.feedback_forms;
create policy "Owners can read their own forms"
  on public.feedback_forms for select
  to authenticated
  using (auth.uid() = owner_id);

drop policy if exists "Anyone can submit encrypted feedback" on public.feedback_submissions;
create policy "Anyone can submit encrypted feedback"
  on public.feedback_submissions for insert
  to anon, authenticated
  with check (exists (
    select 1 from public.feedback_forms f where f.id = form_id
  ));

drop policy if exists "Only form owners can read submissions" on public.feedback_submissions;
create policy "Only form owners can read submissions"
  on public.feedback_submissions for select
  to authenticated
  using (exists (
    select 1 from public.feedback_forms f
    where f.id = form_id and f.owner_id = auth.uid()
  ));

grant select on public.feedback_forms to anon, authenticated;
grant insert on public.feedback_forms to authenticated;
grant select, insert on public.feedback_submissions to anon, authenticated;
