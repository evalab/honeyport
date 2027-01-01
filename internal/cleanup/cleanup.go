package cleanup

import "errors"

func CloseAll(initialErr error, closers ...func() (err error)) (err error) {
	err = initialErr

	for _, closeFn := range closers {
		err = errors.Join(err, closeFn())
	}

	return err
}
