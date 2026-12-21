import { Controller, Get, Query, Injectable } from "@nestjs/common"; import { DataSource } from "typeorm";
@Injectable()
export class UsersService { constructor(private readonly ds: DataSource) {}
  findByName(name: string) { return this.ds.query(`SELECT * FROM users WHERE name = '${name}'`); } }
@Controller("users")
export class UsersController { constructor(private readonly users: UsersService) {}
  @Get() find(@Query("name") name: string) { return this.users.findByName(name); } }
