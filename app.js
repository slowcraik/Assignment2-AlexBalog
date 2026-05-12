require('./utils.js');
require('dotenv').config();
const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo').default;
const bcrypt = require('bcrypt');
const saltRounds = 12;

const app = express();

const Joi = require('joi');

const PORT = process.env.PORT || 3000;
const expireTime = 60 * 60 * 1000; //expires after 1 hour  (minutes * seconds * millis)

const mongodb_host = process.env.MONGODB_HOST;
const mongodb_user = process.env.MONGODB_USER;
const mongodb_password = process.env.MONGODB_PASSWORD;
const mongodb_user_database = process.env.MONGODB_USER_DATABASE;
const mongodb_session_database = process.env.MONGODB_SESSION_DATABASE;
const mongodb_session_secret = process.env.MONGODB_SESSION_SECRET;

const node_session_secret = process.env.NODE_SESSION_SECRET;

const { database } = include('databaseConnection');
const userCollection = database.db(mongodb_user_database).collection('users');

userCollection.createIndex({ email: 1 }, { unique: true });

app.set('view engine', 'ejs');

app.use(express.urlencoded({ extended: false }));
app.use(express.json());

var mongoStore = MongoStore.create({
    mongoUrl: `mongodb+srv://${mongodb_user}:${mongodb_password}@${mongodb_host}/${mongodb_session_database}`,
    crypto: {
        secret: mongodb_session_secret
    }
});

app.use(session({
    secret: node_session_secret,
    store: mongoStore, //default is memory store 
    saveUninitialized: false,
    resave: true
}
));

function isValidSession(req, res, next) {
    if (req.session.authenticated) {
        app.locals.name = req.session.name;
        app.locals.email = req.session.email;
    }
    next();
};

function isAdmin(req, res, next) {
    if (!req.session.authenticated) {
        res.redirect('/login');
        return;
    }
    if (req.session.userType !== "admin") {
        app.locals.pageTitle = "403 Forbidden ";
        res.status(403).render('403'); 
        return;
    } 
    next();   
};

const navLinks = [
	{ name: "Home", url: "/" },
	{ name: "Members", url: "/members" },
	{ name: "Login", url: "/login" },
	{ name: "Signup", url: "/signup" },
	{ name: "Admin", url: "/admin" },
	{ name: "Logout", url: "/logout" },
	{ name: "404", url: "/dne" },
	{ name: "403", url: "/admin" }
];

app.use((req,res,next) => {
	const pathFolders = req.path.split("/").slice(1);
	const folder = "/" + pathFolders[0];
	app.locals.folder = folder;
	app.locals.navLinks = navLinks;
    app.locals.authenticated = req.session?.authenticated ? true : false;
    app.locals.authorized = req.session?.userType === "admin" ? true : false;
	next();
});

app.get('/', isValidSession, (req, res) => {
    app.locals.pageTitle = "Home";
    res.render('index');
});

app.get('/login', (req, res) => {
    if (req.session.authenticated) {
        res.redirect('/');
        return;
    }
    app.locals.pageTitle = "Login";
    res.render('login');
});


app.post('/login', async (req, res) => {
    let email = req.body.email;
    let password = req.body.password;
    let errorMsg = "";

    if (email && password) {

        const schema = Joi.string().max(50).required();

        const valdiationResult = schema.validate(email);
        if (valdiationResult.error != null) {
            console.log(valdiationResult.error);
            res.redirect('/login');
            return;
        }

        const result = await userCollection.find({ email: email }).project({ name: 1, email: 1, password: 1, type: 1, _id: 1 }).toArray();
        console.log(result);

        if (result.length === 1 && await bcrypt.compare(password, result[0].password)) {
            console.log("Login successful");
            req.session.authenticated = true;
            req.session.name = result[0].name;
            req.session.email = email;
            req.session.userType = result[0].type;
            req.session.cookie.maxAge = expireTime;

            if (req.session.userType == "admin") {
                app.locals.authorized = true;
            } else app.locals.authorized = false;

            res.redirect('/members');
            return;
        }
        else {
            if (result.length != 1) {
                console.log("Invalid user");
            } else console.log("Invalid password");

            errorMsg = "<p>Invalid <b>user/password</b>.</p>";

            res.render('loginFail', { error: errorMsg });
            return;
        }
    }
    else {
        if (!email && !password) errorMsg = `<p><b>Email</b> and <b>password</b> can't be empty.</p>`;
        else if (!email) errorMsg = `<p><b>Email</b> can't be empty.</p>`;
        else if (!password) errorMsg = `<p><b>Password</b> can't be empty.</p>`;

        res.render('loginFail', { error: errorMsg });
        return;
    }
});


app.get('/signup', (req, res) => {
    if (req.session.authenticated) {
        res.redirect('/');
        return;
    }
    app.locals.pageTitle = "Signup";
    res.render('signup');
});

app.post('/signup', async (req, res) => {
    let name = req.body.name;
    let email = req.body.email;
    let password = req.body.password;
    let errorMsg = "";

    if (name && email && password) {

        const schema = Joi.object(
            {
                name: Joi.string().max(20).required(),
                email: Joi.string().max(50).required(),
                password: Joi.string().max(20).required()
            }
        );

        const valdiationResult = schema.validate({ name, email, password });
        if (valdiationResult.error != null) {
            console.log(valdiationResult.error);
            res.redirect('/signup');
            return;
        }

        let hashedPassword = await bcrypt.hash(password, saltRounds);

        try {
            await userCollection.insertOne({ name: name, email: email, password: hashedPassword, type: "user" });
            console.log("User successfully added.");
        } catch (error) {
            if (error.code === 11000) {
                errorMsg = "<p><b>Email</b> is already taken.</p>";
                res.render('signupFail', {error: errorMsg});
                return;
            }
            throw error;
        }

        req.session.authenticated = true;
        req.session.name = name;
        req.session.email = email;
        req.session.userType = "user";
        req.session.cookie.maxAge = expireTime;

        res.redirect('/members');
        return;
    }
    else {

        const fields = [];

        if (!name) fields.push("<b>Name</b>");
        if (!email) fields.push("<b>Email</b>");
        if (!password) fields.push("<b>Password</b>");

        if (fields.length === 1) {
            errorMsg += `<p>${fields[0]} can't be empty.</p>`;
        } else if (fields.length === 2) {
            errorMsg += `<p>${fields[0]} and ${fields[1]} can't be empty.</p>`;
        } else {
            errorMsg += `<p>${fields[0]}, ${fields[1]}, and ${fields[2]} can't be empty.</p>`;
        }

        res.render('signupFail', {error: errorMsg});
        return;
    }

});


app.get('/members', isValidSession, (req, res) => {
    if (!req.session.authenticated) {
        res.redirect('/');
        return;
    }

    const images = ["hani.jpg", "raven.jpg", "yaniShany.jpg"];

    app.locals.pageTitle = "Members";
    res.render('members', {img: images});
});

app.get('/admin', isValidSession, isAdmin, async (req, res) => {
    const users = await userCollection.find().project({ name: 1, email: 1, type: 1 }).toArray();

    app.locals.pageTitle = "Admin";
    res.render('admin', {users: users});

});

app.post('/promote', isValidSession, isAdmin, async (req, res) => {
    const user = req.body.email;
    const schema = Joi.string().max(50).required();

    const valdiationResult = schema.validate(user);
    if (valdiationResult.error != null) {
        console.log(valdiationResult.error);
        res.redirect('/admin');
        return;
    }
    
    
    await userCollection.updateOne({email: user}, {$set: {type: "admin"}}, {upsert: true});
    res.redirect('/admin');
});

app.post('/demote', isValidSession, isAdmin, async (req, res) => {
    const user = req.body.email;
    const schema = Joi.string().max(50).required();

    const valdiationResult = schema.validate(user);
    if (valdiationResult.error != null) {
        console.log(valdiationResult.error);
        res.redirect('/admin');
        return;
    }

    await userCollection.updateOne({email: user}, {$set: {type: "user"}}, {upsert: true});
    res.redirect('/admin');
});


app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/');
})



app.use(express.static(__dirname + "/public"));

app.get(/.*/, (req, res) => {
    app.locals.pageTitle = "404 Not Found";
    res.status(404).render('404');
});

app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});