package main

func Must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func MustOk[T any](v T, ok bool) T {
	if !ok {
		panic("not ok")
	}
	return v
}

func Must0(err error) {
	if err != nil {
		panic(err)
	}
}
