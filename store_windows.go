package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
	_ "modernc.org/sqlite"
)

// A single encrypted snapshot preserves references and commits atomically.
type store struct {
	db  *sql.DB
	rev int64
}

func protect(src []byte, encrypt bool) ([]byte, error) {
	if len(src) == 0 {
		return nil, errors.New("配置为空")
	}
	in := windows.DataBlob{Size: uint32(len(src)), Data: &src[0]}
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, errors.New("无法使用当前 Windows 帐户保护或读取数据")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func (s *store) open(path string) (Library, error) {
	var l Library
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return l, err
	}
	db.SetMaxOpenConns(1)
	s.db = db
	if _, err = db.Exec("CREATE TABLE IF NOT EXISTS library(id INTEGER PRIMARY KEY, rev INTEGER NOT NULL, data BLOB NOT NULL)"); err != nil {
		return l, err
	}
	var raw []byte
	err = db.QueryRow("SELECT rev,data FROM library WHERE id=1").Scan(&s.rev, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	data, err := protect(raw, false)
	if err != nil {
		return l, err
	}
	if err = json.Unmarshal(data, &l); err != nil {
		return l, err
	}
	return l, l.validate()
}

func (s *store) save(l Library) error {
	data, err := json.Marshal(l)
	if err != nil {
		return err
	}
	raw, err := protect(data, true)
	if err != nil {
		return err
	}
	res, err := s.db.Exec("INSERT INTO library VALUES (1,?,?) ON CONFLICT(id) DO UPDATE SET rev=excluded.rev,data=excluded.data WHERE library.rev=?", s.rev+1, raw, s.rev)
	if err != nil {
		return errors.New("配置写入失败，请检查磁盘和目录权限")
	}
	rows, err := res.RowsAffected()
	if err != nil || rows != 1 {
		return errors.New("配置已由其他实例更改，请重新打开")
	}
	s.rev++
	return nil
}
