def handle(read_param, write_out):
    value = read_param("name")
    message = "hello " + value
    write_out(message)
