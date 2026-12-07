# pairwise-auto-backup-restore

## 领域

应用开发

## 主题

自动备份与恢复

## 说明

备份按校验、存储按冗余、写入按原子。

## 目录

- `desktop/__init__.py`
- `desktop/backup.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_backup.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
