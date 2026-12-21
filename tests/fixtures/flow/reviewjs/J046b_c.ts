import { Controller, Get, Query, Injectable } from "@nestjs/common"; import { DataSource } from "typeorm";
@Controller("users")
export class UsersController { constructor(private readonly ds: DataSource) {}
  @Get() find(@Query("name") name: string) { return this.ds.query(`SELECT * FROM users WHERE name = '${name}'`); } }
