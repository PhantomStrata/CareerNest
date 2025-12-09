-- Fix the trigger for user_applications table
-- The trigger was trying to update 'updated_at' but the column is named 'last_updated'

-- Drop the old trigger
DROP TRIGGER IF EXISTS update_user_applications_updated_at ON user_applications;

-- Create a new function specifically for user_applications
CREATE OR REPLACE FUNCTION update_application_last_updated()
RETURNS TRIGGER AS $$
BEGIN
    NEW.last_updated = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Create the correct trigger
CREATE TRIGGER update_user_applications_last_updated 
    BEFORE UPDATE ON user_applications
    FOR EACH ROW 
    EXECUTE FUNCTION update_application_last_updated();

COMMENT ON TRIGGER update_user_applications_last_updated ON user_applications IS 'Automatically update last_updated timestamp on row update';
