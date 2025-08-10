const express = require('express');
const router = express.Router();
const User = require('../model/User');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
require('dotenv').config();

// Helper function for standardized responses
const sendResponse = (res, status, success, message, data = null) => {
    const response = { success, message };
    if (data) response.data = data;
    return res.status(status).json(response);
};

// Welcome route
router.get('/', (req, res) => {
    sendResponse(res, 200, true, "Welcome to Food Donation User Service");
});

// Register a user
router.post('/registeruser', async (req, res) => {
    try {
        const { email, fullName, password, location, userType } = req.body;

        // Validate required fields
        if (!email || !fullName || !password || !location || !userType) {
            return sendResponse(res, 400, false, 'All fields are required');
        }

        // Check if user exists
        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return sendResponse(res, 400, false, 'Email already exists');
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Create new user
        const newUser = new User({
            email,
            fullName,
            password: hashedPassword,
            location,
            userType
        });

        // Save user
        const savedUser = await newUser.save();
        
        // Remove password from response
        const userResponse = savedUser.toObject();
        delete userResponse.password;

        sendResponse(res, 201, true, 'User registered successfully', userResponse);

    } catch (err) {
        console.error('Registration error:', err);
        sendResponse(res, 500, false, 'Internal server error');
    }
});

// Login user
router.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return sendResponse(res, 400, false, 'Email and password are required');
        }

        const user = await User.findOne({ email });
        if (!user) {
            return sendResponse(res, 400, false, 'Invalid credentials');
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return sendResponse(res, 400, false, 'Invalid credentials');
        }

        const token = jwt.sign(
            { userId: user._id, userType: user.userType },
            process.env.SECRET_KEY,
            { expiresIn: '1d' }
        );

        const userData = {
            _id: user._id,
            email: user.email,
            fullName: user.fullName,
            location: user.location,
            userType: user.userType
        };

        res.cookie('token', token, {
            maxAge: 24 * 60 * 60 * 1000,
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict'
        });

        sendResponse(res, 200, true, `Welcome back ${user.fullName}`, { user: userData, token });

    } catch (error) {
        console.error('Login error:', error);
        sendResponse(res, 500, false, 'Internal server error');
    }
});

// Get user profile by ID
router.get('/profile/:id', async (req, res) => {
    try {
        const user = await User.findById(req.params.id).select('-password');
        if (!user) {
            return sendResponse(res, 404, false, 'User not found');
        }
        sendResponse(res, 200, true, 'User profile retrieved', user);
    } catch (error) {
        console.error('Profile error:', error);
        sendResponse(res, 500, false, 'Internal server error');
    }
});

// ... [Keep your other routes with similar updates to response handling]

module.exports = router;