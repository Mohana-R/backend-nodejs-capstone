
const express = require('express');
const router = express.Router();

const connectToDatabase = require('../models/db');
const bcryptjs = require('bcryptjs');
const jwt = require('jsonwebtoken');
const logger = require('../logger');

const JWT_SECRET = process.env.JWT_SECRET;
const { body, validationResult } = require('express-validator');

router.post('/register', async (req, res) => {
    try {
        // Task 1: Connect to secondChance database
        const db = await connectToDatabase();

        // Task 2: Access users collection
        const collection = db.collection("users");

        // Task 3: Check if email already exists
        const existingEmail = await collection.findOne({
            email: req.body.email
        });

        if (existingEmail) {
            logger.error('Email id already exists');
            return res.status(400).json({
                error: 'Email id already exists'
            });
        }

        // Task 4: Hash the password
        const salt = await bcryptjs.genSalt(10);
        const hash = await bcryptjs.hash(req.body.password, salt);

        // Task 5: Insert user into database
        const newUser = await collection.insertOne({
            email: req.body.email,
            firstName: req.body.firstName,
            lastName: req.body.lastName,
            password: hash,
            createdAt: new Date(),
        });

        // Task 6: Generate JWT token
        const payload = {
            user: {
                id: newUser.insertedId,
            },
        };

        const authtoken = jwt.sign(payload, JWT_SECRET);

        // Task 7: Log successful registration
        logger.info('User registered successfully');

        // Task 8: Return email and token
        const email = req.body.email;
        res.json({ authtoken, email });

    } catch (e) {
        logger.error(e);
        return res.status(500).send('Internal server error');
    }
});

// Login API
router.post('/login', async (req, res) => {
    try {
        // Task 1: Connect to secondChance database
        const db = await connectToDatabase();

        // Task 2: Access users collection
        const collection = db.collection("users");

        // Task 3: Find user by email
        const theUser = await collection.findOne({
            email: req.body.email
        });

        if (theUser) {
            // Task 4: Compare entered password with stored hash
            let result = await bcryptjs.compare(
                req.body.password,
                theUser.password
            );

            if (!result) {
                logger.error('Passwords do not match');
                return res.status(404).json({
                    error: 'Wrong password'
                });
            }

            // Task 5: Fetch user details
            const userName = theUser.firstName;
            const userEmail = theUser.email;

            // Task 6: Generate JWT token
            let payload = {
                user: {
                    id: theUser._id.toString(),
                },
            };

            const authtoken = jwt.sign(payload, JWT_SECRET);

            res.json({ authtoken, userName, userEmail });

        } else {
            // Task 7: User not found
            logger.error('User not found');
            return res.status(404).json({
                error: 'User not found'
            });
        }

    } catch (e) {
        logger.error(e);
        return res.status(500).send('Internal server error');
    }
});

// Update User Profile API
router.put('/update', [
    body('firstName').optional().trim().notEmpty()
        .withMessage('First name cannot be empty'),
    body('lastName').optional().trim().notEmpty()
        .withMessage('Last name cannot be empty')
], async (req, res) => {

    // Task 2: Validate input
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
        logger.error('Validation errors in update request', errors.array());
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        // Task 3: Check if email is present in the header
        const email = req.headers.email;

        if (!email) {
            logger.error('Email not found in the request headers');
            return res.status(400).json({
                error: "Email not found in the request headers"
            });
        }

        // Task 4: Connect to MongoDB
        const db = await connectToDatabase();
        const collection = db.collection("users");

        // Task 5: Find user credentials in database
        const existingUser = await collection.findOne({ email });

        if (!existingUser) {
            logger.error('User not found');
            return res.status(404).json({
                error: 'User not found'
            });
        }

        // Update user details
        const updates = {};

        if (req.body.firstName !== undefined) {
            updates.firstName = req.body.firstName;
        }

        if (req.body.lastName !== undefined) {
            updates.lastName = req.body.lastName;
        }

        if (Object.keys(updates).length === 0) {
            return res.status(400).json({
                error: 'No profile details provided'
            });
        }

        updates.updatedAt = new Date();

        // Task 6: Update user credentials in database
        const updatedUser = await collection.findOneAndUpdate(
            { email },
            { $set: updates },
            { returnDocument: 'after' }
        );

        // Task 7: Create JWT authentication
        const payload = {
            user: {
                id: updatedUser._id.toString(),
            },
        };

        const authtoken = jwt.sign(payload, JWT_SECRET);

        logger.info('User profile updated successfully');

        res.json({ authtoken });

    } catch (e) {
        logger.error(e);
        return res.status(500).send('Internal server error');
    }
});

module.exports = router;
