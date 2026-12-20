const { ApolloServer } = require("@apollo/server"); const { Pool } = require("pg"); const pool = new Pool();
const resolvers = { Query: { user: async (_, { id }) => pool.query("SELECT * FROM users WHERE id = " + id) } };
new ApolloServer({ typeDefs: "", resolvers });
