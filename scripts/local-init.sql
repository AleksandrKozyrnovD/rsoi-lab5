-- Local Compose uses a shared development DB. Runs only on an empty volume.
-- Kubernetes uses the separate databases and roles in k8s/postgres instead.
CREATE TABLE IF NOT EXISTS hotels (
  hotel_uid uuid PRIMARY KEY,
  name text NOT NULL,
  country text NOT NULL,
  city text NOT NULL,
  address text NOT NULL,
  stars bigint NOT NULL,
  price bigint NOT NULL
);
INSERT INTO hotels (hotel_uid, name, country, city, address, stars, price)
VALUES ('049161bb-badd-4fa8-9d90-87c9a82b0668', 'Ararat Park Hyatt Moscow',
        'Россия', 'Москва', 'Неглинная ул., 4', 5, 10000)
ON CONFLICT (hotel_uid) DO NOTHING;
