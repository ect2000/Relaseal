-- Interface language per user (null = from the browser).
alter table relaseal.users add column locale text check (locale in ('es','en'));
