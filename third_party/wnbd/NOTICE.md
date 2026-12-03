# WNBD 0.7.0

Драйвер Windows Network Block Device и клиент `wnbd-client`, используемые Panic Vault для
подключения хранилища как обычного диска.

- Проект: https://github.com/cloudbase/wnbd (тег `0.7.0`)
- Лицензия: LGPL-2.1 (исходный код доступен по ссылке выше)
- Copyright (c) 2019 SUSE LLC, Cloudbase Solutions
- Бинарные файлы и подписанный драйвер взяты без изменений из пакета Ceph for Windows
  (Cloudbase Solutions).

Установщик Panic Vault ставит драйвер только если он ещё не установлен в системе
(`wnbd-client install-driver wnbd.inf`), и удаляет его при деинсталляции, только если ставил сам.

Библиотеки среды выполнения MSVC (`msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`),
нужные `libwnbd.dll`, кладутся рядом при сборке установщика (распространяемые компоненты
Microsoft Visual C++).
