#!/usr/bin/env python3

from flask import request, session
from flask_restful import Resource
from sqlalchemy.exc import IntegrityError

from config import app, db, api
from models import User, Recipe, UserSchema, RecipeSchema


def get_logged_in_user():
    """Return the User for the id stored in the session, or None."""
    user_id = session.get('user_id')
    if not user_id:
        return None
    return User.query.filter(User.id == user_id).first()


class Signup(Resource):
    def post(self):
        data = request.get_json() or {}

        username = data.get('username')
        password = data.get('password')
        password_confirmation = data.get('password_confirmation')

        errors = []
        if not username:
            errors.append('Username must be present.')
        if not password:
            errors.append('Password must be present.')
        elif password_confirmation is not None and password != password_confirmation:
            errors.append('Password and password confirmation must match.')

        if errors:
            return {'errors': errors}, 422

        user = User(
            username=username,
            image_url=data.get('image_url'),
            bio=data.get('bio'),
        )
        user.password_hash = password

        try:
            db.session.add(user)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return {'errors': ['Username must be unique.']}, 422

        session['user_id'] = user.id

        return UserSchema().dump(user), 201


class CheckSession(Resource):
    def get(self):
        user = get_logged_in_user()
        if user:
            return UserSchema().dump(user), 200

        return {'errors': ['Unauthorized']}, 401


class Login(Resource):
    def post(self):
        data = request.get_json() or {}

        username = data.get('username')
        password = data.get('password')

        user = User.query.filter(User.username == username).first()

        if user and user.authenticate(password):
            session['user_id'] = user.id
            return UserSchema().dump(user), 200

        return {'errors': ['Invalid username or password.']}, 401


class Logout(Resource):
    def delete(self):
        if session.get('user_id'):
            session['user_id'] = None
            return {}, 204

        return {'errors': ['Unauthorized']}, 401


class RecipeIndex(Resource):
    def get(self):
        user = get_logged_in_user()
        if not user:
            return {'errors': ['Unauthorized']}, 401

        recipes = Recipe.query.all()
        return [RecipeSchema().dump(recipe) for recipe in recipes], 200

    def post(self):
        user = get_logged_in_user()
        if not user:
            return {'errors': ['Unauthorized']}, 401

        data = request.get_json() or {}

        errors = []
        recipe = Recipe(user_id=user.id)

        # Each assignment runs the model's validation, so we can collect
        # every error instead of stopping at the first one.
        for field in ('title', 'instructions'):
            try:
                setattr(recipe, field, data.get(field))
            except ValueError as e:
                errors.append(str(e))

        minutes = data.get('minutes_to_complete')
        try:
            recipe.minutes_to_complete = (
                int(minutes) if minutes not in (None, '') else None
            )
        except (TypeError, ValueError):
            errors.append('Minutes to complete must be a number.')

        if errors:
            return {'errors': errors}, 422

        try:
            db.session.add(recipe)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return {'errors': ['Recipe is not valid.']}, 422

        return RecipeSchema().dump(recipe), 201


api.add_resource(Signup, '/signup', endpoint='signup')
api.add_resource(CheckSession, '/check_session', endpoint='check_session')
api.add_resource(Login, '/login', endpoint='login')
api.add_resource(Logout, '/logout', endpoint='logout')
api.add_resource(RecipeIndex, '/recipes', endpoint='recipes')


if __name__ == '__main__':
    app.run(port=5555, debug=True)