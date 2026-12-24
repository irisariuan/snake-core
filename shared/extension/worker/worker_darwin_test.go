package worker

func tryMore(try func(string, func() error)) { leftOpen(try) }
