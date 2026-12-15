package store

import "errors"

func Open() (*Store, error) {
	return nil, errors.New("the Windows token store is not in this build")
}
