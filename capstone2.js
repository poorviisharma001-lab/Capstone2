// Run: node app.js
// Requires: npm install express mongoose bcryptjs jsonwebtoken body-parser cors

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const cors = require('cors');

const app = express();
app.use(bodyParser.json());
app.use(cors());

const JWT_SECRET = 'supersecretkey';

// ------------------- Mongoose Models -------------------
mongoose.connect('mongodb://127.0.0.1:27017/blog_platform', { useNewUrlParser: true, useUnifiedTopology: true });

const userSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    bio: String
});
userSchema.pre('save', async function(next){
    if(this.isModified('password')){
        this.password = await bcrypt.hash(this.password, 10);
    }
    next();
});
const User = mongoose.model('User', userSchema);

const postSchema = new mongoose.Schema({
    title: String,
    content: String,
    author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    comments: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Comment' }],
    createdAt: { type: Date, default: Date.now }
});
const Post = mongoose.model('Post', postSchema);

const commentSchema = new mongoose.Schema({
    text: String,
    author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    post: { type: mongoose.Schema.Types.ObjectId, ref: 'Post' },
    createdAt: { type: Date, default: Date.now }
});
const Comment = mongoose.model('Comment', commentSchema);

// ------------------- Middleware -------------------
const authMiddleware = (req,res,next)=>{
    const token = req.headers['authorization'];
    if(!token) return res.status(401).json({error:'No token'});
    try{
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch(err){
        res.status(401).json({error:'Invalid token'});
    }
}

// ------------------- Auth Routes -------------------
app.post('/signup', async (req,res)=>{
    const {username,email,password} = req.body;
    try{
        const user = new User({username,email,password});
        await user.save();
        res.json({message:'User created'});
    }catch(err){ res.status(400).json({error:err.message}); }
});

app.post('/login', async (req,res)=>{
    const {email,password} = req.body;
    const user = await User.findOne({email});
    if(!user) return res.status(400).json({error:'User not found'});
    const match = await bcrypt.compare(password,user.password);
    if(!match) return res.status(400).json({error:'Invalid password'});
    const token = jwt.sign({id:user._id,username:user.username},JWT_SECRET);
    res.json({token,user:{id:user._id,username:user.username}});
});

// ------------------- Post Routes -------------------
app.post('/posts', authMiddleware, async (req,res)=>{
    const {title,content} = req.body;
    const post = new Post({title,content,author:req.user.id});
    await post.save();
    res.json(post);
});

app.get('/posts', async (req,res)=>{
    const posts = await Post.find().populate('author','username').populate({path:'comments',populate:{path:'author','select':'username'}});
    res.json(posts);
});

app.put('/posts/:id', authMiddleware, async (req,res)=>{
    const post = await Post.findById(req.params.id);
    if(post.author.toString()!==req.user.id) return res.status(403).json({error:'Unauthorized'});
    post.title = req.body.title || post.title;
    post.content = req.body.content || post.content;
    await post.save();
    res.json(post);
});

app.delete('/posts/:id', authMiddleware, async (req,res)=>{
    const post = await Post.findById(req.params.id);
    if(post.author.toString()!==req.user.id) return res.status(403).json({error:'Unauthorized'});
    await post.remove();
    res.json({message:'Deleted'});
});

// ------------------- Comment Routes -------------------
app.post('/comments/:postId', authMiddleware, async (req,res)=>{
    const {text} = req.body;
    const comment = new Comment({text,author:req.user.id,post:req.params.postId});
    await comment.save();
    const post = await Post.findById(req.params.postId);
    post.comments.push(comment._id);
    await post.save();
    res.json(comment);
});

app.delete('/comments/:id', authMiddleware, async (req,res)=>{
    const comment = await Comment.findById(req.params.id);
    if(comment.author.toString()!==req.user.id) return res.status(403).json({error:'Unauthorized'});
    await comment.remove();
    res.json({message:'Deleted'});
});

// ------------------- Simple Frontend -------------------
app.get('/', (req,res)=>{
    res.send(`
        <h2>Simple Blog Platform API</h2>
        <p>Use Postman or frontend to test endpoints:</p>
        <ul>
            <li>POST /signup</li>
            <li>POST /login</li>
            <li>GET /posts</li>
            <li>POST /posts</li>
            <li>PUT /posts/:id</li>
            <li>DELETE /posts/:id</li>
            <li>POST /comments/:postId</li>
            <li>DELETE /comments/:id</li>
        </ul>
    `);
});

app.listen(5000,()=>console.log('Server running on http://localhost:5000'));
